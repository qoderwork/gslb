package svc

import (
	"bytes"
	"fmt"
	"text/template"
	"time"

	"gslb/internal/config"
)

// unitTemplate mirrors ismad's structure but drops sudo/VRTS-specific notes.
// gslb reads only its own config, so we can apply stricter hardening.
const unitTemplate = `[Unit]
Description=DNS Failover Agent (gslb)
After=network-online.target
Wants=network-online.target
# Never give up: transient host faults (disk full, DNS flap, network down)
# must self-heal. RestartSec caps the retry rate at one every 5s.
StartLimitIntervalSec=0

[Service]
Type=simple
User={{.User}}
{{- if .Group}}
Group={{.Group}}
{{- end}}
ExecStart={{.BinaryPath}} run --config {{.ConfigPath}}
Restart=always
RestartSec=5s
TimeoutStopSec=15s
{{- if .Watchdog}}
WatchdogSec={{.WatchdogSec}}
NotifyAccess=main
{{- end}}
LimitCORE=infinity
MemoryMax=128M
TasksMax=64
# Go's soft memory limit: keep the GC well inside MemoryMax so the kernel
# OOM killer never has to kill the agent.
Environment=GOMEMLIMIT=96MiB
StandardOutput=journal
StandardError=journal
SyslogIdentifier=gslb
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
PrivateDevices=yes
DevicePolicy=closed
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths={{.WorkDir}} {{.LogDir}}
ReadOnlyPaths={{.KeyFile}}

[Install]
WantedBy=multi-user.target
`

// RenderUnit produces the systemd unit file for cfg.
func RenderUnit(cfg *config.Config) ([]byte, error) {
	t, err := template.New("unit").Parse(unitTemplate)
	if err != nil {
		return nil, err
	}
	data := struct {
		User, Group, BinaryPath, ConfigPath string
		WorkDir, LogDir, KeyFile            string
		Watchdog                            bool
		WatchdogSec                         int
	}{
		User:        cfg.Service.User,
		Group:       cfg.Service.Group,
		BinaryPath:  cfg.Service.BinaryPath,
		ConfigPath:  cfg.Service.ConfigPath,
		WorkDir:     cfg.Service.WorkDir,
		LogDir:      cfg.Service.LogDir,
		KeyFile:     cfg.DNS.KeyFile,
		Watchdog:    cfg.Watchdog.Enabled,
		WatchdogSec: cfg.WatchdogSec(),
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("render unit: %w", err)
	}
	return buf.Bytes(), nil
}

// BackupName returns a timestamped backup path for an existing unit.
func BackupName(unitPath string, at time.Time) string {
	return fmt.Sprintf("%s.bak.%d", unitPath, at.Unix())
}
