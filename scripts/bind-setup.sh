#!/usr/bin/env bash
# BIND setup for gslb on the authoritative server (10.0.0.72).
#
# Usage: ./bind-setup.sh [ZONE] [KEY_NAME]
#   defaults: ZONE=nms.ha.com   KEY_NAME=ha-dns-key.
#
# Run as root on the DNS server. Creates:
#   - a dedicated TSIG key (default ha-dns-key.)
#   - a master zone (default nms.ha.com) with allow-update limited to that key
#
# Re-running is safe: existing named.conf entries are left as-is.
# It intentionally does NOT touch nms.harman.com (owned by InfoScale VCS).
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

KEY_DIR="${KEY_DIR:-/etc/gslb/keys}"
NAMED_CONF="${NAMED_CONF:-/etc/named.conf}"
ZONE_DIR="${ZONE_DIR:-/var/named}"
ZONE_FILE="${ZONE_DIR}/${ZONE}.zone"
KEYFILE="${KEY_DIR}/${KEY_BARE}.key"

echo "[1/5] Generate TSIG key ${KEY_NAME}"
mkdir -p "${KEY_DIR}"
if ! compgen -G "${KEY_DIR}/K${KEY_BARE}.+*.private" > /dev/null; then
    (cd "${KEY_DIR}" && dnssec-keygen -a HMAC-SHA256 -b 256 -n HOST "${KEY_BARE}")
fi
PRIV=$(ls "${KEY_DIR}"/K"${KEY_BARE}".+*.private | head -1)
# dnssec-keygen writes "Key: <base64>"; tolerate older "Secret:" and .key format.
SECRET=$(awk '/^Key:/{print $2; exit}' "${PRIV}")
if [ -z "${SECRET}" ]; then
    SECRET=$(awk '/^Secret:/{print $2; exit}' "${PRIV}")
fi
if [ -z "${SECRET}" ]; then
    PUB=$(ls "${KEY_DIR}"/K"${KEY_BARE}".+*.key | head -1)
    SECRET=$(awk 'NF>0{print $NF; exit}' "${PUB}")
fi
if [ -z "${SECRET}" ]; then
    echo "ERROR: cannot extract TSIG secret from ${PRIV}" >&2
    exit 1
fi
cat > "${KEYFILE}" <<EOF
key "${KEY_NAME}" {
    algorithm hmac-sha256;
    secret "${SECRET}";
};
EOF
chmod 600 "${KEYFILE}"
echo "  key file: ${KEYFILE}"

echo "[2/5] Create zone file ${ZONE}"
mkdir -p "${ZONE_DIR}"
if [ ! -f "${ZONE_FILE}" ]; then
cat > "${ZONE_FILE}" <<EOF
\$TTL 300
@       IN SOA  ns1.${ZONE}. admin.${ZONE}. (
                2026121601 ; serial (bump on every manual edit)
                3600       ; refresh
                900        ; retry
                1209600    ; expire
                300 )      ; negative TTL
@       IN NS   ns1.${ZONE}.
ns1     IN A    ${MASTER}
EOF
    echo "  zone file created: ${ZONE_FILE}"
else
    echo "  zone file already exists, kept: ${ZONE_FILE}"
fi
chown named:named "${ZONE_FILE}" 2>/dev/null || true

echo "[3/5] Add zone + key to ${NAMED_CONF}"
if ! grep -qF "key \"${KEY_NAME}\"" "${NAMED_CONF}"; then
cat >> "${NAMED_CONF}" <<EOF

// gslb: dedicated TSIG key for ${ZONE}
key "${KEY_NAME}" {
    algorithm hmac-sha256;
    secret "${SECRET}";
};
EOF
fi
if ! grep -qF "zone \"${ZONE}\"" "${NAMED_CONF}"; then
cat >> "${NAMED_CONF}" <<EOF
zone "${ZONE}" IN {
    type master;
    file "${ZONE_FILE}";
    allow-update { key "${KEY_NAME}"; };
    allow-query { any; };
};
EOF
fi

echo "[4/5] Delegation note (manual, only if clients use another resolver)"
echo "  ${ZONE} is an independent zone; ${MASTER} is its master."
echo "  Clients querying ${MASTER} directly need nothing else."
echo "  If an upstream DNS must resolve it, add there:"
echo "    ${ZONE}.        IN NS  ns1.${ZONE}."
echo "    ns1.${ZONE}.    IN A   ${MASTER}"
echo "  (or point a forward/stub zone for ${ZONE} at ${MASTER}.)"

echo "[5/5] Validate and reload"
named-checkconf "${NAMED_CONF}"
named-checkzone "${ZONE}" "${ZONE_FILE}"
if command -v rndc >/dev/null 2>&1 && rndc status >/dev/null 2>&1; then
    rndc reload
else
    systemctl reload named
fi

echo "DONE. Copy ${KEYFILE} to each VM as /etc/gslb/${KEY_BARE}.key (0640 root:gslb)."
