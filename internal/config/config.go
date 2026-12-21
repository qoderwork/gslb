// Package config loads and validates gslb's local per-node configuration.
//
// Shared backend candidates are NOT here: they live in the DNS TXT record
// named by DNS.ConfigTxt so one edit reaches all nodes (see internal/dnscli).
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultConfigPath = "/etc/gslb/gslb.yaml"
	DefaultUser       = "gslb"
	DefaultUnitName   = "gslb.service"
)

// Config is the local configuration for one gslb agent.
type Config struct {
	Service  ServiceConfig  `yaml:"service"`
	DNS      DNSConfig      `yaml:"dns"`
	Lease    LeaseConfig    `yaml:"lease"`
	Probe    ProbeConfig    `yaml:"probe"`
	Log      LogConfig      `yaml:"log"`
	Site     string         `yaml:"site"`
	NodeIP   string         `yaml:"node_ip"`
	Watchdog WatchdogConfig `yaml:"watchdog"`
	// Metrics, when Listen is non-empty (e.g. "127.0.0.1:9298"), serves
	// Prometheus text metrics at GET /metrics. Empty disables the listener.
	Metrics MetricsConfig `yaml:"metrics"`
	// Alert optionally POSTs critical events as JSON to a webhook URL.
	Alert AlertConfig `yaml:"alert"`
}

// MetricsConfig controls the optional Prometheus /metrics endpoint.
type MetricsConfig struct {
	// Listen is the bind address, e.g. "127.0.0.1:9298"; empty = disabled.
	// It is deliberately not 0.0.0.0 by default: bind to loopback and let a
	// local Prometheus scrape (or firewall rules) control access.
	Listen string `yaml:"listen"`
}

// AlertConfig controls the optional outbound webhook for critical events.
type AlertConfig struct {
	// URL receives POST {"event":..., ...} JSON for critical events.
	// Empty = disabled. Only http/https URLs are accepted.
	URL     string        `yaml:"url"`
	Timeout time.Duration `yaml:"timeout"` // per POST; 0 = 3s
	// Events is the allow-list of event names to send; empty = built-in
	// critical set (leader_lost, all_down, all_down_delete, readback_mismatch,
	// cycle_failing, probe_blind, link_failure, health_read_error).
	Events []string `yaml:"events"`
}

// LogConfig controls the rotating file log sink (lumberjack), mirroring ismad.
type LogConfig struct {
	Level   string        `yaml:"level"`   // debug | info | warn | error
	Format  string        `yaml:"format"`  // json | console
	Console bool          `yaml:"console"` // also mirror to stderr (journald)
	File    LogFileConfig `yaml:"file"`
}

// LogFileConfig is the rotating file sink configuration.
type LogFileConfig struct {
	Path       string `yaml:"path"`
	MaxSizeMB  int    `yaml:"max_size_mb"`
	MaxBackups int    `yaml:"max_backups"`
	MaxAgeDays int    `yaml:"max_age_days"`
	Compress   bool   `yaml:"compress"`
}

// ServiceConfig mirrors ismad's service block: systemd install metadata.
type ServiceConfig struct {
	User       string `yaml:"user"`
	Group      string `yaml:"group,omitempty"`
	BinaryPath string `yaml:"binary_path"`
	ConfigPath string `yaml:"config_path"`
	WorkDir    string `yaml:"work_dir"`
	LogDir     string `yaml:"log_dir"`
	UnitName   string `yaml:"unit_name"`
}

// DNSConfig describes the shared authoritative server and zone we write to.
type DNSConfig struct {
	Server      string `yaml:"server"`       // host:port, e.g. 10.0.0.72:53
	Zone        string `yaml:"zone"`         // nms.ha.com.
	ServiceName string `yaml:"service_name"` // nms.ha.com.
	KeyFile     string `yaml:"key_file"`     // BIND-format key file, base64 secret
	Key         string `yaml:"key"`          // inline TSIG key: "alg:name:base64" (alternative to key_file)
	KeyName     string `yaml:"key_name"`     // TSIG key name, trailing dot
	Algorithm   string `yaml:"algorithm"`    // override/supply TSIG algorithm, e.g. hmac-sha512
	ConfigTxt   string `yaml:"config_txt"`   // _config.nms.ha.com.
	OwnerTxt    string `yaml:"owner_txt"`    // _owner.nms.ha.com.
	// HealthTxt is the per-node health summary used as a second observation
	// point: _health.nms.ha.com. Defaults to _health.<zone>.
	HealthTxt string `yaml:"health_txt"`
	RecordTTL uint32 `yaml:"record_ttl"` // A-record TTL in seconds
	// Timeout bounds one DNS exchange attempt budget (UDP retries + TCP
	// fallback) against a single server. 0 means DefaultDNSTimeout (2s).
	Timeout time.Duration `yaml:"timeout"`
	// FallbackServers are additional authoritative servers (host:port) tried
	// in order when the primary (or an earlier fallback) fails with a network
	// error/timeout. A received DNS response (any RCODE, including SERVFAIL)
	// or a TSIG verification failure does NOT fail over, so a rejected UPDATE
	// is never re-sent to another server ambiguously.
	FallbackServers []string `yaml:"fallback_servers"`
	// HealthGCRetention is the maximum age (in either time direction) for a
	// peer _health RR before the leader may delete it during a cycle. 0
	// disables automatic leader GC. The gslb health-purge command uses its own
	// --max-age and does not read this value.
	HealthGCRetention time.Duration `yaml:"health_gc_retention"`
}

// DefaultDNSTimeout is used when dns.timeout is unset or zero.
const DefaultDNSTimeout = 2 * time.Second

// TimeoutOrDefault returns the configured per-server DNS exchange budget.
func (d DNSConfig) TimeoutOrDefault() time.Duration {
	if d.Timeout > 0 {
		return d.Timeout
	}
	return DefaultDNSTimeout
}

// ServerList returns primary server followed by configured fallbacks, with
// empty and duplicate entries removed while preserving order.
func (d DNSConfig) ServerList() []string {
	out := make([]string, 0, 1+len(d.FallbackServers))
	seen := make(map[string]bool, 1+len(d.FallbackServers))
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	add(d.Server)
	for _, s := range d.FallbackServers {
		add(s)
	}
	return out
}

// LeaseConfig controls the TXT lease used for single-writer selection.
type LeaseConfig struct {
	TTL           time.Duration `yaml:"ttl"`
	RenewInterval time.Duration `yaml:"renew_interval"`
}

// ProbeConfig controls health checking of all candidates.
type ProbeConfig struct {
	Interval        time.Duration `yaml:"interval"`
	Timeout         time.Duration `yaml:"timeout"`
	FailThreshold   int           `yaml:"fail_threshold"`
	OKThreshold     int           `yaml:"ok_threshold"`
	Mode            string        `yaml:"mode"` // http | https | tcp
	HTTPPath        string        `yaml:"http_path"`
	HTTPMethod      string        `yaml:"http_method"` // GET | HEAD
	Port            int           `yaml:"port"`
	TLSInsecure     bool          `yaml:"tls_insecure"`      // skip TLS verification (like curl -k)
	AcceptAnyStatus bool          `yaml:"accept_any_status"` // any HTTP response means reachable
}

// WatchdogConfig controls systemd sd_notify heartbeat.
type WatchdogConfig struct {
	Enabled bool `yaml:"enabled"`
	// Seconds is the systemd watchdog timeout. 0 means auto:
	// max(15s, probe.interval * 5). It must exceed the worst-case cycle
	// budget, otherwise a slow DNS server causes false restarts.
	Seconds int `yaml:"seconds"`
}

// Default returns a usable configuration with safe, conservative values.
// Derived DNS names (service_name/config_txt/owner_txt) are filled from the
// zone by derive().
func Default() *Config {
	cfg := &Config{
		Service: ServiceConfig{
			User:       DefaultUser,
			BinaryPath: "/usr/local/bin/gslb",
			ConfigPath: DefaultConfigPath,
			WorkDir:    "/var/lib/gslb",
			LogDir:     "/var/log/gslb",
			UnitName:   DefaultUnitName,
		},
		DNS: DNSConfig{
			Server:            "10.0.0.72:53",
			Zone:              "nms.ha.com.",
			KeyFile:           "/etc/gslb/ha-dns-key.key",
			RecordTTL:         30,
			Timeout:           DefaultDNSTimeout,
			HealthGCRetention: time.Hour,
		},
		Lease: LeaseConfig{
			TTL:           30 * time.Second,
			RenewInterval: 10 * time.Second,
		},
		Probe: ProbeConfig{
			Interval:      2 * time.Second,
			Timeout:       1 * time.Second,
			FailThreshold: 3,
			OKThreshold:   2,
			// Health API provided by the nginx layer: curl -k
			// https://<host>:1443/nginxHealth returns "OK" with HTTP 200.
			Mode:            "https",
			HTTPPath:        "/nginxHealth",
			HTTPMethod:      "GET",
			Port:            1443,
			TLSInsecure:     true,
			AcceptAnyStatus: false, // require a 2xx/3xx from the health API
		},
		Log: LogConfig{
			Level:   "info",
			Format:  "json",
			Console: false, // file sink already holds everything; keep journal quiet
			File: LogFileConfig{
				Path:       "/var/log/gslb/gslb.log",
				MaxSizeMB:  30,
				MaxBackups: 10,
				MaxAgeDays: 30,
				Compress:   true,
			},
		},
		Site:     "", // operator must set; empty is rejected by Validate
		NodeIP:   "", // operator must set; empty is rejected by Validate
		Watchdog: WatchdogConfig{Enabled: true, Seconds: 15},
	}
	cfg.derive()
	return cfg
}

// derive fills omitted DNS names from dns.zone so a customer environment only
// needs the key file + domain (+ server): service_name defaults to the zone
// apex, config_txt to _config.<zone>, owner_txt to _owner.<zone>. A missing
// trailing dot is tolerated and added. key_name stays empty when unset, which
// means "use the key name found inside the key file".
func (c *Config) derive() {
	c.DNS.Zone = ensureFQDN(c.DNS.Zone)
	if c.DNS.ServiceName == "" {
		c.DNS.ServiceName = c.DNS.Zone
	}
	c.DNS.ServiceName = ensureFQDN(c.DNS.ServiceName)
	if c.DNS.ConfigTxt == "" && c.DNS.Zone != "" {
		c.DNS.ConfigTxt = "_config." + c.DNS.Zone
	}
	c.DNS.ConfigTxt = ensureFQDN(c.DNS.ConfigTxt)
	if c.DNS.OwnerTxt == "" && c.DNS.Zone != "" {
		c.DNS.OwnerTxt = "_owner." + c.DNS.Zone
	}
	c.DNS.OwnerTxt = ensureFQDN(c.DNS.OwnerTxt)
	if c.DNS.HealthTxt == "" && c.DNS.Zone != "" {
		c.DNS.HealthTxt = "_health." + c.DNS.Zone
	}
	c.DNS.HealthTxt = ensureFQDN(c.DNS.HealthTxt)
	c.DNS.KeyName = ensureFQDN(c.DNS.KeyName)
}

func ensureFQDN(s string) string {
	if s == "" {
		return s
	}
	return strings.TrimSuffix(s, ".") + "."
}

// LoadFile reads path and returns a validated config.
func LoadFile(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return Parse(b)
}

// Parse decodes YAML and fills unspecified fields from Default.
func Parse(b []byte) (*Config, error) {
	cfg := Default()
	if err := yaml.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	// If the YAML sets dns.zone but omits the names derived from it, re-derive
	// them from the new zone instead of keeping Default()'s nms.ha.com values.
	var raw struct {
		DNS struct {
			Zone        *string `yaml:"zone"`
			ServiceName *string `yaml:"service_name"`
			ConfigTxt   *string `yaml:"config_txt"`
			OwnerTxt    *string `yaml:"owner_txt"`
			HealthTxt   *string `yaml:"health_txt"`
			Key         *string `yaml:"key"`
			KeyFile     *string `yaml:"key_file"`
		} `yaml:"dns"`
	}
	if err := yaml.Unmarshal(b, &raw); err == nil {
		if raw.DNS.Zone != nil {
			if raw.DNS.ServiceName == nil {
				cfg.DNS.ServiceName = ""
			}
			if raw.DNS.ConfigTxt == nil {
				cfg.DNS.ConfigTxt = ""
			}
			if raw.DNS.OwnerTxt == nil {
				cfg.DNS.OwnerTxt = ""
			}
			if raw.DNS.HealthTxt == nil {
				cfg.DNS.HealthTxt = ""
			}
		}
		// Default() carries a key_file for the standard deployment; an inline
		// key must explicitly replace it rather than collide with it.
		if raw.DNS.Key != nil && raw.DNS.KeyFile == nil {
			cfg.DNS.KeyFile = ""
		}
	}
	cfg.derive()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// WriteTemplate writes a commented default config to w (used by install).
func WriteTemplate(w io.Writer) error {
	b, err := yaml.Marshal(Default())
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// MaxSharedInterval is the largest cycle interval a node may run with,
// whether it comes from the shared TXT or the local probe.interval fallback.
//
// A Cycle is bounded by CycleTimeout and the loop then waits one interval
// before the next Cycle, so the conservative worst-case gap between two
// lease Acquire calls is CycleTimeout + interval. Require two interval-sized
// windows of slack inside the lease TTL:
//
//	CycleTimeout + 2*interval <= lease.ttl
//
// i.e. interval <= (lease.ttl - CycleTimeout) / 2. With the defaults
// (ttl=30s, watchdog=15s -> cycle=13s) the cap is 8s.
//
// The bound is derived from THIS node's lease.ttl. The shared TXT is
// cluster-wide, so a cluster whose nodes use different lease.ttl values must
// size it against the smallest one; nodes with a tighter local value clamp
// and warn on larger TXT intervals.
func (c *Config) MaxSharedInterval() time.Duration {
	if c.Lease.TTL <= 0 {
		return 0
	}
	slack := c.Lease.TTL - c.CycleTimeout()
	if slack <= 0 {
		return 0
	}
	// Truncate to whole seconds: shared intervals are published as integer
	// seconds, and rounding down keeps the bound conservative.
	return (slack / 2).Truncate(time.Second)
}

// ValidateSharedInterval checks an operator-supplied shared interval.
func (c *Config) ValidateSharedInterval(d time.Duration) error {
	if d <= 0 {
		return fmt.Errorf("shared interval must be > 0")
	}
	max := c.MaxSharedInterval()
	if max <= 0 {
		// Fail closed: with an unsafe local lease/watchdog combination there
		// is no provably safe cluster interval, so do not silently skip the
		// bound and publish a value that can outlive the lease.
		return fmt.Errorf("cannot validate shared interval %s: lease safety bound is <= 0 (lease.ttl=%s must exceed one worst-case cycle budget %s = watchdog.seconds-2s); fix lease.ttl/watchdog.seconds in the local config first",
			d, c.Lease.TTL, c.CycleTimeout())
	}
	if d > max {
		return fmt.Errorf("shared interval %s exceeds lease safety bound %s ((lease.ttl - cycle timeout)/2); lower --interval or raise lease.ttl/watchdog.seconds in the local config", d, max)
	}
	return nil
}

// Validate checks the config is complete and internally consistent.
// siteTagRE bounds the characters a site tag may use: it is spliced into a
// "backends=ip@SITE" TXT record verbatim, so quotes, spaces and control
// characters are rejected rather than escaped.
var siteTagRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,16}$`)

func isValidSiteTag(s string) bool { return siteTagRE.MatchString(s) }

// IsLoopbackListen reports whether a host:port listen address is loopback
// only (127.0.0.0/8, ::1, or the hostname "localhost"). Empty host (":9298")
// or 0.0.0.0/:: means all interfaces and is NOT loopback: /metrics has no
// authentication, so those are rejected by Validate.
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Config) Validate() error {
	var errs []string
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Sprintf(format, args...))
	}

	if c.Service.User == "" {
		add("service.user must not be empty")
	}
	if c.Service.ConfigPath == "" {
		add("service.config_path must not be empty")
	}
	if c.Service.UnitName == "" {
		add("service.unit_name must not be empty")
	}

	if c.DNS.Server == "" {
		add("dns.server must not be empty")
	} else if host, _, err := net.SplitHostPort(c.DNS.Server); err != nil || host == "" {
		add("dns.server must be host:port, got %q", c.DNS.Server)
	}
	for i, srv := range c.DNS.FallbackServers {
		host, _, err := net.SplitHostPort(strings.TrimSpace(srv))
		if err != nil || host == "" {
			add("dns.fallback_servers[%d] must be host:port, got %q", i, srv)
		}
	}
	if c.DNS.Timeout < 0 {
		add("dns.timeout must be >= 0 (0 means default %s), got %s", DefaultDNSTimeout, c.DNS.Timeout)
	}
	if c.DNS.HealthGCRetention < 0 {
		add("dns.health_gc_retention must be >= 0 (0 disables leader GC), got %s", c.DNS.HealthGCRetention)
	}
	for name, v := range map[string]string{
		"dns.zone":         c.DNS.Zone,
		"dns.service_name": c.DNS.ServiceName,
		"dns.config_txt":   c.DNS.ConfigTxt,
		"dns.owner_txt":    c.DNS.OwnerTxt,
	} {
		if v == "" {
			add("%s must not be empty", name)
		}
	}
	switch {
	case c.DNS.KeyFile == "" && c.DNS.Key == "":
		add("one of dns.key_file or dns.key must be set")
	case c.DNS.KeyFile != "" && c.DNS.Key != "":
		add("dns.key_file and dns.key are mutually exclusive")
	}
	for name, v := range map[string]string{
		"dns.zone":         c.DNS.Zone,
		"dns.service_name": c.DNS.ServiceName,
		"dns.key_name":     c.DNS.KeyName,
		"dns.config_txt":   c.DNS.ConfigTxt,
		"dns.owner_txt":    c.DNS.OwnerTxt,
		"dns.health_txt":   c.DNS.HealthTxt,
	} {
		if v != "" && !strings.HasSuffix(v, ".") {
			add("%s must be an absolute FQDN with trailing dot: %q", name, v)
		}
	}
	if c.DNS.HealthTxt != "" && c.DNS.Zone != "" &&
		!strings.HasSuffix(strings.ToLower(c.DNS.HealthTxt), strings.ToLower(c.DNS.Zone)) {
		add("dns.health_txt (%q) must be inside dns.zone (%q); a record outside the zone returns NXDOMAIN/REFUSED and silently disables the second observation point", c.DNS.HealthTxt, c.DNS.Zone)
	}
	if c.DNS.RecordTTL == 0 {
		add("dns.record_ttl must be > 0")
	}

	if c.Lease.TTL <= 0 {
		add("lease.ttl must be > 0")
	}
	if c.Lease.RenewInterval <= 0 {
		add("lease.renew_interval must be > 0")
	}
	if c.Lease.TTL > 0 && c.Lease.RenewInterval >= c.Lease.TTL {
		add("lease.renew_interval (%s) must be < lease.ttl (%s)", c.Lease.RenewInterval, c.Lease.TTL)
	}
	// Lease acquisition/renewal only runs inside a Cycle, and the loop waits
	// one interval after each Cycle. A cycle that can consume the whole TTL
	// (or an interval too large to leave two windows of slack) lets the
	// embedded lease expiry pass before the next Acquire. See
	// MaxSharedInterval for the formula.
	if c.Lease.TTL > 0 {
		cycleBudget := c.CycleTimeout()
		switch {
		case cycleBudget >= c.Lease.TTL:
			add("lease.ttl (%s) must exceed one worst-case cycle budget (%s = watchdog.seconds-2s); raise lease.ttl or watchdog.seconds", c.Lease.TTL, cycleBudget)
		case c.Probe.Interval > 0 && c.Probe.Interval > c.MaxSharedInterval():
			add("probe.interval (%s) exceeds the lease-safe interval bound %s ((lease.ttl - cycle budget)/2); lower probe.interval or raise lease.ttl/watchdog.seconds", c.Probe.Interval, c.MaxSharedInterval())
		}
	}

	if c.Probe.Interval <= 0 {
		add("probe.interval must be > 0")
	}
	if c.Probe.Timeout <= 0 {
		add("probe.timeout must be > 0")
	}
	if c.Probe.Timeout >= c.Probe.Interval {
		add("probe.timeout (%s) must be < probe.interval (%s)", c.Probe.Timeout, c.Probe.Interval)
	}
	if c.Probe.FailThreshold < 1 {
		add("probe.fail_threshold must be >= 1")
	}
	if c.Probe.OKThreshold < 1 {
		add("probe.ok_threshold must be >= 1")
	}
	switch c.Probe.Mode {
	case "http", "https":
		if c.Probe.HTTPPath == "" || !strings.HasPrefix(c.Probe.HTTPPath, "/") {
			add("probe.http_path must start with / when mode=%s", c.Probe.Mode)
		}
		switch strings.ToUpper(c.Probe.HTTPMethod) {
		case "", "GET", "HEAD":
		default:
			add("probe.http_method must be GET or HEAD, got %q", c.Probe.HTTPMethod)
		}
	case "tcp":
		// port checked below
	default:
		add("probe.mode must be http, https or tcp, got %q", c.Probe.Mode)
	}
	if c.Probe.Port < 1 || c.Probe.Port > 65535 {
		add("probe.port must be in 1..65535")
	}

	switch strings.ToLower(c.Log.Level) {
	case "", "debug", "info", "warn", "error":
	default:
		add("log.level must be debug|info|warn|error, got %q", c.Log.Level)
	}
	switch strings.ToLower(c.Log.Format) {
	case "", "json", "console", "text":
	default:
		add("log.format must be json or console, got %q", c.Log.Format)
	}
	if !c.Log.Console && c.Log.File.Path == "" {
		add("log: no sink (log.console is false and log.file.path is empty)")
	}
	if c.Log.File.MaxSizeMB < 0 || c.Log.File.MaxBackups < 0 || c.Log.File.MaxAgeDays < 0 {
		add("log.file max_size_mb/max_backups/max_age_days must be >= 0")
	}

	if c.Watchdog.Seconds < 0 || (c.Watchdog.Seconds > 0 && c.Watchdog.Seconds < 3) {
		add("watchdog.seconds must be 0 (auto) or >= 3, got %d", c.Watchdog.Seconds)
	}
	if c.Metrics.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Metrics.Listen); err != nil {
			add("metrics.listen must be host:port or empty, got %q", c.Metrics.Listen)
		} else if !IsLoopbackListen(c.Metrics.Listen) {
			add("metrics.listen %q is not on a loopback address; /metrics has no authentication and would be reachable from the network (use 127.0.0.1:PORT or a firewall/reverse proxy in front)", c.Metrics.Listen)
		}
	}
	if c.Alert.URL != "" {
		if !strings.HasPrefix(c.Alert.URL, "http://") && !strings.HasPrefix(c.Alert.URL, "https://") {
			add("alert.url must start with http:// or https://, got %q", c.Alert.URL)
		}
	}
	if c.Alert.Timeout < 0 {
		add("alert.timeout must be >= 0, got %s", c.Alert.Timeout)
	}

	if c.Site == "" {
		add("site must not be empty (e.g. A or B)")
	} else if !isValidSiteTag(c.Site) {
		// Site is embedded in backends=ip@SITE TXT records; quote/space/
		// control chars would break RR parsing (fail-closed) or be misread.
		add("site %q must match ^[A-Za-z0-9_.-]{1,16}$ (letters, digits, _ . -, at most 16 chars)", c.Site)
	}
	if c.NodeIP == "" || net.ParseIP(c.NodeIP) == nil {
		add("node_ip must be a valid IP, got %q", c.NodeIP)
	}

	// Worst-case DNS calls inside one normal Cycle: read config, health write,
	// lease read+apply, and the A update + read-back (the _health peer read
	// only happens on all-down and is covered by the CycleTimeout itself).
	// Each call may consume a full dns.timeout, so the total must fit inside
	// CycleTimeout or the round gets cut and the watchdog may fire.
	const maxCycleDNSCalls = 5
	if c.DNS.Timeout > 0 && c.CycleTimeout() > 0 &&
		c.DNS.Timeout*maxCycleDNSCalls > c.CycleTimeout() {
		add("dns.timeout (%s) x %d worst-case DNS calls exceeds the per-cycle budget %s (= watchdog.seconds-2s); lower dns.timeout or raise watchdog.seconds",
			c.DNS.Timeout, maxCycleDNSCalls, c.CycleTimeout())
	}

	if len(errs) > 0 {
		return errors.New("invalid config: " + strings.Join(errs, "; "))
	}
	return nil
}

// WatchdogSec returns systemd's WatchdogSec. It must exceed the worst-case
// cycle (several bounded DNS calls), not just the probe interval: with the
// default 2s DNS timeout a single cycle can take ~11s when packets are lost.
// 0 means auto: max(15s, probe.interval * 5).
func (c *Config) WatchdogSec() int {
	if c.Watchdog.Seconds > 0 {
		return c.Watchdog.Seconds
	}
	secs := int(c.Probe.Interval.Seconds()) * 5
	if secs < 15 {
		secs = 15
	}
	return secs
}

// CycleTimeout bounds one decision round so a slow DNS server cannot stack
// several per-call timeouts into a watchdog kill. Two seconds of slack are
// kept for graceful release and the next heartbeat.
func (c *Config) CycleTimeout() time.Duration {
	budget := time.Duration(c.WatchdogSec())*time.Second - 2*time.Second
	if budget < time.Second {
		budget = time.Second
	}
	return budget
}
