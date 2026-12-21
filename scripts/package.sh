#!/usr/bin/env bash
# Build a versioned release directory with sha256 checksums and a manifest.
#
#   VERSION=v1.2.3 scripts/package.sh   (default: git describe --tags --always)
#
# Output: dist/gslb-<version>/
#   bin/gslb-linux-amd64, bin/gslb-linux-arm64
#   SHA256SUMS
#   VERSION
#   gslb-<version>-upgrade.md   (upgrade/rollback steps)
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
COMMIT="${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo none)}"
BUILD_DATE="${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
OUT="dist/gslb-${VERSION}"

rm -rf "${OUT}"
mkdir -p "${OUT}/bin"

for arch in amd64 arm64; do
  GOOS=linux GOARCH="${arch}" CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o "${OUT}/bin/gslb-linux-${arch}" ./cmd/gslb
done

( cd "${OUT}/bin" && sha256sum gslb-linux-* > ../SHA256SUMS )
printf '%s\n' "${VERSION}" > "${OUT}/VERSION"

cat > "${OUT}/gslb-${VERSION}-upgrade.md" <<DOC
# gslb ${VERSION} — upgrade / rollback

Built ${BUILD_DATE} from ${COMMIT}.

## Verify

    cd ${OUT} && sha256sum -c SHA256SUMS

## Upgrade one node

    systemctl stop gslb
    cp -a /usr/local/bin/gslb /usr/local/bin/gslb.bak.${VERSION}
    install -m 0755 bin/gslb-linux-amd64 /usr/local/bin/gslb
    /usr/local/bin/gslb validate-config --config /etc/gslb/gslb.yaml
    systemctl start gslb
    systemctl is-active gslb
    /usr/local/bin/gslb status

(use gslb-linux-arm64 on arm64 hosts). Validate before starting; if the
unit file changed (e.g. watchdog/seed), run \`gslb install --config ...\`
first so systemd picks it up.

## Rollback one node

    systemctl stop gslb
    cp -a /usr/local/bin/gslb.bak.${VERSION} /usr/local/bin/gslb
    systemctl start gslb

Config is never touched by the rollback; if a config change caused the
trouble, \`systemctl stop gslb\` releases the lease and the previous binary
takes over again.
DOC

echo "${OUT}"
ls -l "${OUT}" "${OUT}/bin"
