#!/usr/bin/env bash
# Start a throwaway BIND9 container (no host port), provision a TSIG key and
# an update-enabled zone, then run the real-BIND integration test.
#
# Used by the `bind-integration` CI job; also runnable locally with Docker.
set -euo pipefail

ZONE="realbind.test"
KEY_NAME="ha-dns-key."
CONTAINER="gslb-bind9-ci"

cleanup() { docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true; }
trap cleanup EXIT

work=$(mktemp -d)
mkdir -p "${work}/config" "${work}/zones"

# Throwaway key (hmac-sha256, same shape as `tsig-keygen`).
secret=$(openssl rand -base64 32 | tr -d '\n')
cat > "${work}/config/key.conf" <<KEYEOF
key "${KEY_NAME}" {
    algorithm hmac-sha256;
    secret "${secret}";
};
KEYEOF

cat > "${work}/config/named.conf" <<'CONFEOF'
options {
    directory "/var/cache/bind";
    listen-on { any; };
    listen-on-v6 { none; };
    allow-query { any; };
    recursion no;
    dnssec-validation no;
};
include "/etc/bind/key.conf";

zone "realbind.test" {
    type master;
    file "/var/lib/bind/db.realbind.test";
    allow-update { key "ha-dns-key."; };
};
CONFEOF

cat > "${work}/zones/db.realbind.test" <<'ZEOF'
$TTL 60
@   IN SOA ns.realbind.test. hostmaster.realbind.test. (
        1 7200 3600 1209600 60 )
    IN NS   ns.realbind.test.
ns  IN A    192.0.2.1
ZEOF
chmod -R 0777 "${work}/zones"

# Publish 53/tcp + 53/udp on two random loopback ports; read them back with
# `docker port`. (No fixed port => no clash with any host resolver.)
docker run -d --name "${CONTAINER}" \
    -p 127.0.0.1::53/tcp -p 127.0.0.1::53/udp \
    -v "${work}/config:/etc/bind:ro" \
    -v "${work}/zones:/var/lib/bind" \
    ubuntu/bind9:latest >/dev/null

# Wait until BIND inside the container answers a SOA query over TCP (the
# ubuntu/bind9 image ships `dig`; fall back to a port check if it does not).
for _ in $(seq 1 30); do
    if docker exec "${CONTAINER}" sh -c 'command -v dig >/dev/null && dig @127.0.0.1 realbind.test SOA +short >/dev/null 2>&1'; then
        break
    fi
    if docker exec "${CONTAINER}" sh -c 'command -v ss >/dev/null && ss -lnt 2>/dev/null | grep -q ":53 "' 2>/dev/null; then
        break
    fi
    sleep 1
done
port=$(docker port "${CONTAINER}" 53/tcp 2>/dev/null | head -1 | sed 's/.*://')
if [ -z "${port}" ]; then
    echo "bind9 container did not expose 53/tcp" >&2
    docker logs "${CONTAINER}" >&2 || true
    exit 1
fi
echo "bind9 listening on 127.0.0.1:${port}"

cat > "${work}/key.key" <<KEYEOF
key "${KEY_NAME}" {
    algorithm hmac-sha256;
    secret "${secret}";
};
KEYEOF

export GSLB_BIND_ADDR="127.0.0.1:${port}"
export GSLB_BIND_KEY="${work}/key.key"
export GSLB_BIND_ZONE="${ZONE}."
go test -count=1 -v -run TestRealBindUpdate ./internal/dnscli/
