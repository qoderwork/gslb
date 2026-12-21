#!/usr/bin/env bash
# BIND setup for gslb on the DNS server 10.0.0.72.
#
# Target environment: BIND9 runs in Docker Compose at /opt/jingc/bind9:
#   /opt/jingc/bind9/config -> /etc/bind      (named.conf + keys/includes)
#   /opt/jingc/bind9/zones  -> /var/lib/bind  (master zone files)
#   container name: bind9
#
# Usage: ./bind-setup.sh [ZONE] [KEY_NAME]
#   defaults: ZONE=nms.ha.com   KEY_NAME=ha-dns-key.
#
# Idempotent: re-running reuses the existing key secret and zone file.
# It does NOT touch the harman.com zone or vcs-key (InfoScale VCS owns them).
set -euo pipefail

ZONE="${1:-nms.ha.com}"
ZONE="${ZONE%.}"
KEY_NAME="${2:-ha-dns-key.}"
case "${KEY_NAME}" in
    *.) ;;
    *) KEY_NAME="${KEY_NAME}." ;;
esac
KEY_BARE="${KEY_NAME%.}"
MASTER="${MASTER:-10.0.0.72}"

BIND_DIR="${BIND_DIR:-/opt/jingc/bind9}"
CONTAINER="${CONTAINER:-bind9}"
CONF_DIR="${BIND_DIR}/config"   # -> /etc/bind
ZONE_DIR="${BIND_DIR}/zones"    # -> /var/lib/bind
KEYFILE="${CONF_DIR}/${KEY_BARE}.key"
INCLUDE_FILE="${CONF_DIR}/${ZONE}.conf"
LOCAL_CONF="${CONF_DIR}/named.conf.local"
ZONE_FILE="${ZONE_DIR}/db.${ZONE}"

CHANGED=0
mkdir -p "${CONF_DIR}" "${ZONE_DIR}"

# Resolve the in-container bind user once, before any chown. The TSIG key and
# zone file are bind-mounted from the host, so their host-side ownership must
# match the uid/gid named drops to inside the container.
UID_BIND=$(docker exec "${CONTAINER}" id -u bind 2>/dev/null || echo 100)
GID_BIND=$(docker exec "${CONTAINER}" id -g bind 2>/dev/null || echo 101)

if [ ! -f "${CONF_DIR}/named.conf" ] && [ -z "${ALLOW_ANY_DIR:-}" ]; then
    echo "ERROR: ${CONF_DIR}/named.conf not found (expected bind9 compose at ${BIND_DIR})" >&2
    exit 1
fi

# Backup once per run (config + zones are tiny).
ts=$(date +%Y%m%d%H%M%S)
cp -a "${CONF_DIR}" "${CONF_DIR}.bak.${ts}"
cp -a "${ZONE_DIR}" "${ZONE_DIR}.bak.${ts}"
echo "[backup] ${CONF_DIR}.bak.${ts}, ${ZONE_DIR}.bak.${ts}"

echo "[1/5] TSIG key ${KEY_NAME}"
SECRET=""
if [ -f "${KEYFILE}" ]; then
    SECRET=$(sed -n 's/^[[:space:]]*secret[[:space:]]*"\([^"]*\)".*/\1/p' "${KEYFILE}" | head -1)
fi
if [ -z "${SECRET}" ]; then
    SECRET=$(openssl rand -base64 32)
    cat > "${KEYFILE}" <<EOF
key "${KEY_NAME}" {
    algorithm hmac-sha256;
    secret "${SECRET}";
};
EOF
    CHANGED=1
    echo "  generated: ${KEYFILE}"
else
    echo "  reusing existing: ${KEYFILE}"
fi
# The TSIG secret must never be world-readable on the Docker host. Normalize
# ownership/mode for BOTH newly generated and reused keys: older script
# releases left keys as 0644 root:root. The container bind user is the owner.
chown "${UID_BIND}:${GID_BIND}" "${KEYFILE}"
chmod 0640 "${KEYFILE}"
echo "  permissions: ${UID_BIND}:${GID_BIND} 0640"

echo "[2/5] Zone include ${INCLUDE_FILE}"
if [ ! -f "${INCLUDE_FILE}" ] || ! grep -qF "zone \"${ZONE}\"" "${INCLUDE_FILE}"; then
    cat > "${INCLUDE_FILE}" <<EOF
include "/etc/bind/${KEY_BARE}.key";

zone "${ZONE}" IN {
    type master;
    file "/var/lib/bind/db.${ZONE}";
    allow-update { key "${KEY_NAME}"; };
    allow-query { any; };
};
EOF
    chmod 0644 "${INCLUDE_FILE}"
    CHANGED=1
    echo "  written"
else
    echo "  already present"
fi

if ! grep -qF "include \"/etc/bind/${ZONE}.conf\";" "${LOCAL_CONF}"; then
    printf '\ninclude "/etc/bind/%s.conf";\n' "${ZONE}" >> "${LOCAL_CONF}"
    CHANGED=1
    echo "  include appended to ${LOCAL_CONF}"
fi

echo "[3/5] Zone file ${ZONE_FILE}"
if [ ! -f "${ZONE_FILE}" ]; then
    cat > "${ZONE_FILE}" <<EOF
\$TTL 300
@       IN SOA  ns1.${ZONE}. admin.${ZONE}. (
                2026121601 ; serial (bump on manual edits)
                3600       ; refresh
                900        ; retry
                1209600    ; expire
                300 )      ; negative TTL
@       IN NS   ns1.${ZONE}.
ns1     IN A    ${MASTER}
EOF
    CHANGED=1
    echo "  created"
else
    echo "  already exists, kept"
fi
chown "${UID_BIND}:${GID_BIND}" "${ZONE_FILE}"
chmod 0644 "${ZONE_FILE}"

echo "[4/5] Validate"
docker exec "${CONTAINER}" named-checkconf /etc/bind/named.conf
docker exec "${CONTAINER}" named-checkzone "${ZONE}" "/var/lib/bind/db.${ZONE}"
if [ -f "${ZONE_DIR}/db.harman.com" ]; then
    docker exec "${CONTAINER}" named-checkzone harman.com /var/lib/bind/db.harman.com
fi

if [ "${CHANGED}" = "1" ] || [ "${FORCE_RESTART:-0}" = "1" ]; then
    echo "[5/5] Restart container ${CONTAINER}"
    docker restart "${CONTAINER}" >/dev/null
    for _ in $(seq 1 20); do
        if dig @127.0.0.1 "${ZONE}" SOA +short 2>/dev/null | grep -q .; then break; fi
        sleep 0.5
    done
else
    echo "[5/5] No config change; no restart needed"
fi

if command -v dig >/dev/null 2>&1; then
    echo "=== verify ${ZONE} ==="
    dig @127.0.0.1 "${ZONE}" SOA +short
    dig @127.0.0.1 "ns1.${ZONE}" A +short
fi

echo "DONE."
echo "Key file for gslb agents (copy to /etc/gslb/${KEY_BARE}.key, 0640 root:<service-user>):"
echo "  ${KEYFILE} (BIND-side normalized to ${UID_BIND}:${GID_BIND} 0640)"
echo
echo "Optional: seed shared config TXT (on this host, nsupdate):"
echo "  nsupdate -k ${KEYFILE} <<'EOF'"
echo "  server 127.0.0.1"
echo "  update add _config.${ZONE}. 300 IN TXT \"backends=192.168.1.88@A,192.168.21.88@B,192.168.21.99@B\""
echo "  update add _config.${ZONE}. 300 IN TXT \"ttl=30 interval=2 fail=3 ok=2 probe=https:/nginxHealth:1443 managed=1\""
echo "  send"
echo "  EOF"
