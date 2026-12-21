// gslb - health-gated dynamic DNS updater (lightweight GSLB).
//
// A single binary with subcommands, following ismad's operational model:
// run/once/check/config-show/set-config/install/uninstall/version.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coreos/go-systemd/v22/daemon"

	"gslb/internal/agent"
	"gslb/internal/config"
	"gslb/internal/dnscli"
	"gslb/internal/logx"
	"gslb/internal/svc"
	"gslb/internal/updater"
)

var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "run":
		err = cmdRun(args)
	case "once":
		err = cmdOnce(args)
	case "check":
		err = cmdCheck(args)
	case "config-show":
		err = cmdConfigShow(args)
	case "status":
		err = cmdStatus(args)
	case "health-purge":
		err = cmdHealthPurge(args)
	case "metrics":
		err = cmdMetrics(args)
	case "set-config":
		err = cmdSetConfig(args)
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "validate-config":
		err = cmdValidate(args)
	case "version":
		fmt.Printf("gslb %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		fmt.Printf("commit:     %s\n", commit)
		fmt.Printf("build date: %s\n", buildDate)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`gslb - health-gated dynamic DNS updater (lightweight GSLB)

Usage:
  gslb run            [--config PATH]              Run as systemd service
  gslb once           [--config PATH] [--json]     Run one decision cycle
  gslb check          [--config PATH]              Verify DNS/key/config
  gslb config-show    [--config PATH]              Show shared TXT config + A set
  gslb status         [--config PATH] [--json]     Show owner, lease, A set, backends
  gslb metrics        [--config PATH]               Print the Prometheus metrics once
  gslb health-purge   [--config PATH] [--all] [--max-age D]
                                                   Purge stale _health records (default age 1h)
  gslb set-config     [--config PATH] --backends IP@SITE,... [--ttl N] [...]
  gslb validate-config [--config PATH]             Validate local config
  gslb install        [--config PATH] [options]    Install systemd service (root)
  gslb uninstall      [--purge] [--user U]         Uninstall systemd service (root)
  gslb version                                     Print version
  gslb help                                        This help

Install options:
  --user USER        Run daemon as USER (default: gslb)
  --group GROUP      Run daemon with GROUP
  --source-dir DIR   Directory of the gslb binary
  --no-start         Do not start the service after install
  --no-enable        Do not enable at boot
  --create-user      Create the service user if missing
  --skip-key-check   Skip the pre-install TSIG key validation

Notes:
  --config is the SOURCE config; install copies it to service.config_path
  (/etc/gslb/gslb.yaml). An existing target is kept as-is with a .new template.
`)
}

func defaultConfigPath() string {
	if v := os.Getenv("GSLB_CONFIG"); v != "" {
		return v
	}
	return config.DefaultConfigPath
}

func newFlags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	p := fs.String("config", defaultConfigPath(), "configuration file path")
	return fs, p
}

func load(path string) (*config.Config, error) {
	return config.LoadFile(path)
}

func newDNSClient(cfg *config.Config) (*dnscli.Client, error) {
	return dnscli.NewWithOptionsServers(cfg.DNS.ServerList(), cfg.DNS.KeyName, cfg.DNS.KeyFile,
		cfg.DNS.Key, cfg.DNS.Algorithm, cfg.DNS.TimeoutOrDefault())
}

func cmdRun(args []string) error {
	fs, path := newFlags("run")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	log, closeLog, err := logx.New(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = closeLog() }()
	a, err := agent.New(cfg, log)
	if err != nil {
		return err
	}
	// Flush best-effort webhooks before the logger/file closes. The queue is
	// normally empty at shutdown; bound the wait so a black-holed endpoint
	// cannot stall systemd stop beyond its TimeoutStopSec.
	defer a.CloseEvents(3 * time.Second)
	a.WatchConfig(*path)

	// Optional Prometheus /metrics endpoint (metrics.listen). Loopback by
	// convention; disabled when empty. A bind failure is fatal: an operator
	// who configured metrics should hear about it loudly.
	var stopMetrics func()
	if cfg.Metrics.Listen != "" {
		stopMetrics, err = a.Metrics().Serve(cfg.Metrics.Listen)
		if err != nil {
			return fmt.Errorf("metrics listen %s: %w", cfg.Metrics.Listen, err)
		}
		defer stopMetrics()
		log.Info("metrics: listening", "addr", cfg.Metrics.Listen, "path", "/metrics")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cfg.Watchdog.Enabled {
		_, _ = daemon.SdNotify(false, daemon.SdNotifyReady)
	}
	hb := func() {
		if cfg.Watchdog.Enabled {
			_, _ = daemon.SdNotify(false, daemon.SdNotifyWatchdog)
		}
	}
	err = a.Run(ctx, hb)
	// Best-effort release so standby nodes can take over without waiting TTL.
	relCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	a.GracefulRelease(relCtx)
	if cfg.Watchdog.Enabled {
		_, _ = daemon.SdNotify(false, daemon.SdNotifyStopping)
	}
	return err
}

func cmdOnce(args []string) error {
	fs, path := newFlags("once")
	asJSON := fs.Bool("json", false, "output decision as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	log, closeLog, err := logx.New(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = closeLog() }()
	a, err := agent.New(cfg, log)
	if err != nil {
		return err
	}
	// Ensure webhooks emitted by this one-shot round are delivered (or
	// abandoned after the bounded flush) before the process exits.
	defer a.CloseEvents(3 * time.Second)
	// Bound the one-shot cycle by the same worst-case budget as `run`
	// (watchdog.seconds - 2s), so a black-holed DNS server cannot hang a
	// manual `gslb once` indefinitely.
	ctx, cancel := context.WithTimeout(context.Background(), cfg.CycleTimeout())
	defer cancel()
	cycleErr := a.Cycle(ctx)
	if *asJSON {
		// Emit the structured round result even when the cycle returned an
		// error: the payload carries the error string and captured events,
		// while the non-nil error below still sets the process exit code.
		if res := a.LastCycleResult(); res != nil {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if encErr := enc.Encode(res); encErr != nil {
				return encErr
			}
		}
	}
	if cycleErr != nil {
		return cycleErr
	}
	if !*asJSON {
		fmt.Println("cycle completed")
	}
	return nil
}

// cmdMetrics prints the running daemon's Prometheus metrics by fetching its
// /metrics endpoint (metrics.listen). The CLI process has no metrics of its
// own, so this is the only meaningful way to inspect them from a shell.
func cmdMetrics(args []string) error {
	fs, path := newFlags("metrics")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	// The metrics live in the running daemon's memory, not in this CLI
	// process: fetch them from the daemon's /metrics endpoint instead of
	// printing a fresh zeroed collector.
	url := os.Getenv("GSLB_METRICS_URL")
	if url == "" {
		addr := cfg.Metrics.Listen
		if addr == "" {
			return fmt.Errorf("metrics.listen is empty in %s: enable it and restart gslb, then query the daemon's /metrics endpoint", *path)
		}
		url = "http://" + addr + "/metrics"
	}
	cli := &http.Client{Timeout: 3 * time.Second}
	// url comes from the local config (metrics.listen) or GSLB_METRICS_URL,
	// never from network input, so the SSRF taint rule does not apply here.
	resp, err := cli.Get(url) //nolint:gosec // G704: local loopback metrics endpoint
	if err != nil {
		return fmt.Errorf("query %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("query %s: HTTP %d", url, resp.StatusCode)
	}
	if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
		return err
	}
	return nil
}

// cmdHealthPurge manually removes stale (or all) _health TXT RRs for retired
// nodes. It never touches any other RRset and uses exact-RDATA deletes, so
// sibling records are preserved.
func cmdHealthPurge(args []string) error {
	fs, path := newFlags("health-purge")
	purgeAll := fs.Bool("all", false, "delete all _health records, not only stale ones")
	maxAge := fs.Duration("max-age", time.Hour, "purge records whose |age| exceeds this duration")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *maxAge <= 0 {
		return fmt.Errorf("--max-age must be > 0")
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	c, err := newDNSClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := c.QueryTXT(ctx, cfg.DNS.HealthTxt)
	switch {
	case dnscli.IsNXDomain(err):
		fmt.Println("no _health records (NXDOMAIN); nothing to purge")
		return nil
	case err != nil:
		return fmt.Errorf("read health TXT: %w", err)
	}
	bodies := agent.SelectStaleHealthBodies(res.Strings, time.Now(), *maxAge, *purgeAll)
	if len(bodies) == 0 {
		fmt.Printf("no _health records selected (all=%v max_age=%s)\n", *purgeAll, *maxAge)
		return nil
	}
	for _, b := range bodies {
		fmt.Printf("purge: %s\n", b)
	}
	if err := agent.DeleteHealthRecords(ctx, c, cfg.DNS.HealthTxt, cfg.DNS.Zone, bodies); err != nil {
		return fmt.Errorf("delete health records: %w", err)
	}
	fmt.Printf("purged %d _health record(s)\n", len(bodies))
	return nil
}

func cmdCheck(args []string) error {
	fs, path := newFlags("check")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	c, err := newDNSClient(cfg)
	if err != nil {
		return err
	}
	ctx := context.Background()
	txt, err := c.QueryTXT(ctx, cfg.DNS.ConfigTxt)
	if err != nil {
		return fmt.Errorf("config TXT unreadable: %w", err)
	}
	if _, err := updater.ParseSharedConfig(txt.Strings); err != nil {
		return fmt.Errorf("shared config invalid: %w", err)
	}
	fmt.Printf("check OK: server=%s zone=%s node=%s@%s\n",
		cfg.DNS.Server, cfg.DNS.Zone, cfg.NodeIP, cfg.Site)
	// Clock dependency hint: lease expiry is an absolute Unix timestamp and
	// _health timestamps are compared across nodes, so NTP/chrony is required.
	// Report peers whose _health stamps differ from local time by > threshold.
	if cfg.DNS.HealthTxt != "" {
		if res, err := c.QueryTXT(ctx, cfg.DNS.HealthTxt); err == nil {
			now := time.Now()
			recs := agent.ParseHealthRecords(res.Strings, now, statusHealthFreshWindow(cfg))
			for _, k := range agent.ClockSkewPeers(recs, cfg.NodeIP, now, agent.ClockSkewWarnThreshold) {
				fmt.Printf("WARN: clock skew with %s: peer timestamp is %+dms from local time; check NTP/chrony on both nodes\n",
					k.Node, k.Age.Milliseconds())
			}
		}
	}
	return nil
}

func cmdStatus(args []string) error {
	fs, path := newFlags("status")
	asJSON := fs.Bool("json", false, "output as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	c, err := newDNSClient(cfg)
	if err != nil {
		return err
	}
	// Bound the serial read-only queries; a hung DNS must not hang status forever.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sharedTxt := []string{}
	backends := []updater.Candidate{}
	if txt, err := c.QueryTXT(ctx, cfg.DNS.ConfigTxt); err == nil {
		sharedTxt = txt.Strings
		if s, perr := updater.ParseSharedConfig(txt.Strings); perr == nil {
			backends = s.Backends
		}
	} else if !dnscli.IsNXDomain(err) {
		return fmt.Errorf("read config TXT: %w", err)
	}

	var aSet []string
	if ips, err := c.QueryA(ctx, cfg.DNS.ServiceName); err == nil {
		aSet = ips
	} else if !dnscli.IsNXDomain(err) {
		return fmt.Errorf("read A: %w", err)
	}

	ownerTxt := ""
	if res, err := c.QueryTXT(ctx, cfg.DNS.OwnerTxt); err == nil && len(res.Strings) > 0 {
		ownerTxt = res.Strings[0]
	} else if err != nil && !dnscli.IsNXDomain(err) {
		return fmt.Errorf("read lease TXT: %w", err)
	}

	leaseOwner, leaseRemaining, leaseGen := "", int64(0), uint64(0)
	if ownerTxt != "" {
		p := strings.Fields(ownerTxt)
		if len(p) == 3 {
			leaseOwner = p[0]
			if gen, err := strconv.ParseUint(p[2], 10, 64); err == nil {
				leaseGen = gen
			}
			if exp, err := strconv.ParseInt(p[1], 10, 64); err == nil {
				leaseRemaining = exp - time.Now().Unix()
				if leaseRemaining < 0 {
					leaseRemaining = 0
				}
			}
		}
	}

	isOwner := leaseIsOwner(leaseOwner, cfg.NodeIP, leaseRemaining)

	// Peer health view: read _health like the agent does (same freshness window),
	// but never fail status on it; surface a read error in the view instead.
	healthView := map[string]any{"records": []healthStatusView{}}
	if cfg.DNS.HealthTxt != "" {
		res, hErr := c.QueryTXT(ctx, cfg.DNS.HealthTxt)
		switch {
		case hErr == nil:
			now := time.Now()
			recs := agent.ParseHealthRecords(res.Strings, now, statusHealthFreshWindow(cfg))
			healthView["records"] = buildHealthStatusViews(recs)
			// Peer clock skew hint: lease expiry is an absolute Unix time, so
			// unsynchronized clocks among nodes are a correctness risk.
			if skew := agent.ClockSkewPeers(recs, cfg.NodeIP, now, agent.ClockSkewWarnThreshold); len(skew) > 0 {
				healthView["clock_skew"] = skewViews(skew)
			}
		case dnscli.IsNXDomain(hErr):
			// No health records published yet; keep the empty view.
		default:
			healthView["error"] = hErr.Error()
		}
	}

	out := map[string]any{
		"server":           cfg.DNS.Server,
		"zone":             cfg.DNS.Zone,
		"node":             cfg.NodeIP,
		"site":             cfg.Site,
		"lease_owner":      leaseOwner,
		"lease_expires_s":  leaseRemaining,
		"lease_generation": leaseGen,
		"lease_raw":        ownerTxt,
		"is_owner":         isOwner,
		"backends":         backendViews(backends),
		"current_a":        aSet,
		"shared_config":    sharedTxt,
		"health":           healthView,
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	fmt.Printf("node:    %s@%s (server=%s zone=%s)\n", cfg.NodeIP, cfg.Site, cfg.DNS.Server, cfg.DNS.Zone)
	fmt.Printf("lease:   owner=%s  expires_in=%ds  gen=%d  is_owner=%v\n", leaseOwner, leaseRemaining, leaseGen, isOwner)
	fmt.Printf("A set:   %v\n", aSet)
	fmt.Printf("backends: %d (%v)\n", len(backends), backends)
	printHealthStatus(healthView)
	if skews, ok := healthView["clock_skew"].([]clockSkewView); ok {
		for _, k := range skews {
			fmt.Printf("WARN: clock skew with %s: peer timestamp is %+dms from local time (> %s); check NTP/chrony on both nodes\n",
				k.Node, k.SkewMilliseconds, agent.ClockSkewWarnThreshold)
		}
	}
	return nil
}

// clockSkewView is the JSON shape of one skewed peer _health timestamp.
type clockSkewView struct {
	Node             string `json:"node"`
	SkewMilliseconds int64  `json:"skew_ms"`
}

func skewViews(skew []agent.ClockSkew) []clockSkewView {
	out := make([]clockSkewView, 0, len(skew))
	for _, k := range skew {
		out = append(out, clockSkewView{Node: k.Node, SkewMilliseconds: k.Age.Milliseconds()})
	}
	return out
}

// leaseIsOwner reports whether the local node currently holds a live lease.
// A stale/expired owner string (remaining<=0) must never count as ownership.
func leaseIsOwner(owner, nodeIP string, remainingSeconds int64) bool {
	return owner != "" && owner == nodeIP && remainingSeconds > 0
}

// statusHealthFreshWindow mirrors agent.healthFreshWindow without constructing
// an Agent: one cycle timeout plus two probe intervals, floored at 4s.
func statusHealthFreshWindow(cfg *config.Config) time.Duration {
	fresh := cfg.CycleTimeout() + 2*cfg.Probe.Interval
	if fresh < 4*time.Second {
		fresh = 4 * time.Second
	}
	return fresh
}

// backendView is the stable JSON shape of one backend candidate:
// {"ip":"...","site":"..."} (snake_case/lowercase, consistent with the rest
// of the --json output). The internal updater.Candidate has no JSON tags and
// would otherwise leak Go field names ("IP"/"Site").
type backendView struct {
	IP   string `json:"ip"`
	Site string `json:"site"`
}

func backendViews(list []updater.Candidate) []backendView {
	out := make([]backendView, 0, len(list))
	for _, c := range list {
		out = append(out, backendView{IP: c.IP, Site: c.Site})
	}
	return out
}

// healthStatusView is the JSON/text representation of one parsed _health record.
// Age is exposed in seconds (not time.Duration nanoseconds).
type healthStatusView struct {
	Node       string   `json:"node"`
	AgeSeconds int64    `json:"age_seconds"`
	Fresh      bool     `json:"fresh"`
	Healthy    []string `json:"healthy"`
	Down       []string `json:"down"`
}

func buildHealthStatusViews(records []agent.HealthRecord) []healthStatusView {
	views := make([]healthStatusView, 0, len(records))
	for _, r := range records {
		views = append(views, healthStatusView{
			Node:       r.Node,
			AgeSeconds: int64(r.Age / time.Second),
			Fresh:      r.Fresh,
			Healthy:    r.Healthy,
			Down:       r.Down,
		})
	}
	return views
}

func printHealthStatus(view map[string]any) {
	if msg, ok := view["error"].(string); ok && msg != "" {
		fmt.Printf("health:  read error: %s\n", msg)
		return
	}
	views, _ := view["records"].([]healthStatusView)
	fmt.Printf("health:  %d record(s)\n", len(views))
	for _, v := range views {
		state := "stale"
		if v.Fresh {
			state = "fresh"
		}
		fmt.Printf("  - %-15s age=%4ds %-5s healthy=%v down=%v\n",
			v.Node, v.AgeSeconds, state, v.Healthy, v.Down)
	}
}

func cmdConfigShow(args []string) error {
	fs, path := newFlags("config-show")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	c, err := newDNSClient(cfg)
	if err != nil {
		return err
	}
	ctx := context.Background()
	txt, err := c.QueryTXT(ctx, cfg.DNS.ConfigTxt)
	if err != nil {
		return err
	}
	shared, err := updater.ParseSharedConfig(txt.Strings)
	if err != nil {
		return err
	}
	ips, err := c.QueryA(ctx, cfg.DNS.ServiceName)
	if err != nil && !dnscli.IsNXDomain(err) {
		return err
	}
	out := map[string]any{
		"shared_config": txt.Strings,
		"backends":      backendViews(shared.Backends),
		"current_a":     ips,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func cmdSetConfig(args []string) error {
	fs, path := newFlags("set-config")
	backends := fs.String("backends", "", "comma-separated IP@SITE list")
	ttl := fs.Uint("ttl", 30, "A record TTL")
	interval := fs.Int("interval", 2, "probe interval seconds")
	failN := fs.Int("fail", 3, "failure threshold")
	okN := fs.Int("ok", 2, "success threshold")
	probe := fs.String("probe", "https:/nginxHealth:1443", "probe spec")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *backends == "" {
		return fmt.Errorf("--backends is required")
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	c, err := newDNSClient(cfg)
	if err != nil {
		return err
	}
	// Validate the generated config before writing it.
	txts := []string{
		"backends=" + *backends,
		fmt.Sprintf("ttl=%d interval=%d fail=%d ok=%d probe=%s", *ttl, *interval, *failN, *okN, *probe),
		// Marks the list as operator-owned so running nodes never re-add themselves.
		"managed=1",
	}
	if _, err := updater.ParseSharedConfig(txts); err != nil {
		return fmt.Errorf("refusing to write invalid config: %w", err)
	}
	if err := cfg.ValidateSharedInterval(time.Duration(*interval) * time.Second); err != nil {
		return fmt.Errorf("refusing to write unsafe interval: %w", err)
	}
	up := dnscli.Update{
		Zone:    cfg.DNS.Zone,
		Deletes: []string{cfg.DNS.ConfigTxt + " TXT"},
	}
	for _, s := range txts {
		up.Adds = append(up.Adds, fmt.Sprintf(`%s 300 IN TXT "%s"`, cfg.DNS.ConfigTxt, s))
	}
	if err := c.Apply(context.Background(), up); err != nil {
		return fmt.Errorf("write config TXT: %w", err)
	}
	fmt.Printf("config written: %s\n", cfg.DNS.ConfigTxt)
	return nil
}

// loadConfigForInstall loads and validates the source config for `gslb
// install`. A missing source file is the supported fresh-host case: the
// commented default template is installed (see svc.newConfigData), so the
// intentionally incomplete Default (empty site/node_ip) is returned without
// Validate. Any other load failure (bad YAML, failed validation, permission)
// is returned: silently substituting defaults would install a template while
// the operator believes their existing config was used.
func loadConfigForInstall(path string) (*config.Config, error) {
	cfg, err := load(path)
	if err == nil {
		return cfg, nil
	}
	// errors.Is (not os.IsNotExist) so the %w wrapper added by LoadFile and
	// Windows ERROR_PATH_NOT_FOUND for a missing parent dir are recognized.
	if errors.Is(err, fs.ErrNotExist) {
		return config.Default(), nil
	}
	return nil, fmt.Errorf("refusing to install with invalid config %s: %w (fix it, or move/remove the file for a fresh-host template install)", path, err)
}

// preflightInstallKey validates TSIG material before an install that starts
// the service, so a bad key/algorithm fails the install instead of causing a
// systemd restart loop. It is offline (constructs the signer, sends no DNS
// query). Fresh-host template installs (no source config file yet) and
// explicit --skip-key-check are allowed through.
func preflightInstallKey(configPath string, cfg *config.Config, skip bool, out io.Writer) error {
	return preflightInstallKeyFor(configPath, cfg, skip, cfg.Service.User, out)
}

// preflightInstallKeyFor is preflightInstallKey with an explicit service
// user: installing as root may read a key the service user cannot, which
// would still crash-loop the unit after a "successful" install.
func preflightInstallKeyFor(configPath string, cfg *config.Config, skip bool, serviceUser string, out io.Writer) error {
	if skip {
		_, _ = fmt.Fprintln(out, "[INFO] TSIG preflight skipped (--skip-key-check)")
		return nil
	}
	_, statErr := os.Stat(configPath)
	switch {
	case statErr == nil:
		// Existing source config: validate its TSIG material below.
	case errors.Is(statErr, fs.ErrNotExist):
		// Fresh-host template install; no key exists on disk yet.
		_, _ = fmt.Fprintln(out, "[INFO] No source config file; installing the default template without TSIG preflight.")
		_, _ = fmt.Fprintln(out, "[INFO] After writing /etc/gslb/gslb.yaml and the key, run: gslb validate-config && systemctl restart gslb")
		return nil
	default:
		// Permission or other filesystem error must not masquerade as a
		// template install.
		return fmt.Errorf("cannot stat config %s: %w", configPath, statErr)
	}
	c, err := newDNSClient(cfg)
	if err != nil {
		return fmt.Errorf("pre-install TSIG preflight failed: %w; fix the key/config and rerun, verify with `gslb validate-config`, or pass --skip-key-check", err)
	}
	name, alg := c.KeyInfo()
	_, _ = fmt.Fprintf(out, "[INFO] TSIG preflight OK: name=%s algorithm=%s\n", name, alg)
	if cfg.DNS.KeyFile != "" && serviceUser != "" {
		if err := checkKeyReadableBy(serviceUser, cfg.DNS.KeyFile); err != nil {
			return err
		}
	}
	return nil
}

// fallbackKeyReadable is the static check used when the user-switching probe
// is unavailable (non-root caller or no runuser): a file is considered
// readable by the service user when it is world-readable, or it is not and
// the user owns it. install gives the service group read access itself, so
// only absence of any read bit is treated as a real failure here.
func fallbackKeyReadable(fi os.FileInfo, user string) bool {
	perm := fi.Mode().Perm()
	if perm&0o004 != 0 {
		return true
	}
	if perm&0o040 != 0 {
		// Group read bit: `install -g <service-group>` / chown -g gives the
		// service user access; a static check cannot verify membership.
		return true
	}
	return false
}

// checkKeyReadableBy verifies the service user can actually read the key
// file. Best-effort probe via `runuser`/`su`; when the probe cannot run
// (e.g. not root), a static world/group readability check is used instead.
func checkKeyReadableBy(user, keyFile string) error {
	fi, err := os.Stat(keyFile)
	if err != nil {
		return fmt.Errorf("service user %s cannot read TSIG key %s: %w", user, keyFile, err)
	}
	// World-readable: always OK.
	if fi.Mode()&0o004 != 0 {
		return nil
	}
	readable := fallbackKeyReadable(fi, user)
	if _, lookErr := exec.LookPath("runuser"); lookErr == nil && os.Geteuid() == 0 {
		// Only root can switch users; runuser gives an exact answer.
		readable = exec.Command("runuser", "-u", user, "--", "test", "-r", keyFile).Run() == nil
	}
	if !readable {
		return fmt.Errorf("service user %s cannot read TSIG key %s (mode %s); install it readable by the service user, e.g. `install -o root -g %s -m 0640 %s %s`, or pass --skip-key-check",
			user, keyFile, fi.Mode().Perm(), user, keyFile, keyFile)
	}
	return nil
}

func cmdInstall(args []string) error {
	fs, path := newFlags("install")
	user := fs.String("user", "", "service user")
	group := fs.String("group", "", "service group")
	sourceDir := fs.String("source-dir", "", "directory containing gslb binary")
	noStart := fs.Bool("no-start", false, "do not start after install")
	noEnable := fs.Bool("no-enable", false, "do not enable at boot")
	createUser := fs.Bool("create-user", false, "create service user if missing")
	skipKeyCheck := fs.Bool("skip-key-check", false, "skip pre-install TSIG key validation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfigForInstall(*path)
	if err != nil {
		return err
	}
	serviceUser := cfg.Service.User
	if *user != "" {
		serviceUser = *user
	}
	if err := preflightInstallKeyFor(*path, cfg, *skipKeyCheck, serviceUser, os.Stdout); err != nil {
		return err
	}
	return svc.Install(cfg, svc.Options{
		User:       *user,
		Group:      *group,
		ConfigPath: *path,
		BaseDir:    *sourceDir,
		NoStart:    *noStart,
		NoEnable:   *noEnable,
		CreateUser: *createUser,
	}, os.Stdout)
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "remove config, logs and state")
	user := fs.String("user", "", "expected service user (safety check)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return svc.Uninstall(svc.Options{User: *user}, os.Stdout, *purge)
}

func cmdValidate(args []string) error {
	fs, path := newFlags("validate-config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	c, err := newDNSClient(cfg)
	if err != nil {
		return fmt.Errorf("TSIG key invalid: %w", err)
	}
	name, alg := c.KeyInfo()
	fmt.Printf("config OK: %s (server=%s zone=%s user=%s site=%s node=%s)\n",
		*path, cfg.DNS.Server, cfg.DNS.Zone, cfg.Service.User, cfg.Site, cfg.NodeIP)
	fmt.Printf("TSIG OK: name=%s algorithm=%s\n", name, alg)
	return nil
}
