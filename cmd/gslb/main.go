// gslb - health-gated dynamic DNS updater (lightweight GSLB).
//
// A single binary with subcommands, following ismad's operational model:
// run/once/check/config-show/set-config/install/uninstall/version.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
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
	return dnscli.NewWithOptions(cfg.DNS.Server, cfg.DNS.KeyName, cfg.DNS.KeyFile,
		cfg.DNS.Key, cfg.DNS.Algorithm, 2*time.Second)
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
	a.WatchConfig(*path)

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
	if err := a.Cycle(context.Background()); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]string{"result": "cycle completed"})
	}
	fmt.Println("cycle completed")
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
	return nil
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
		"backends":      shared.Backends,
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

func cmdInstall(args []string) error {
	fs, path := newFlags("install")
	user := fs.String("user", "", "service user")
	group := fs.String("group", "", "service group")
	sourceDir := fs.String("source-dir", "", "directory containing gslb binary")
	noStart := fs.Bool("no-start", false, "do not start after install")
	noEnable := fs.Bool("no-enable", false, "do not enable at boot")
	createUser := fs.Bool("create-user", false, "create service user if missing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := load(*path)
	if err != nil {
		// Fresh host: fall back to defaults so install still works.
		cfg = config.Default()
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
