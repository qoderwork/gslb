module gslb

go 1.27.5

require (
	codeberg.org/miekg/dns v0.6.158
	github.com/coreos/go-systemd/v22 v22.8.0
	gopkg.in/natefinch/lumberjack.v2 v2.2.1
	gopkg.in/yaml.v3 v3.0.1
)

require (
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect; security: GO-2026-7051/7052 (fixed in v0.64.0); miekg/dns v0.6.158 requires v0.63.0, pinned higher until upstream bumps
	golang.org/x/sys v0.50.0 // indirect
)
