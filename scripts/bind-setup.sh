#!/usr/bin/env bash
# BIND setup for gslb on the authoritative server (10.0.0.72).
# Run as root on the DNS server. This creates:
#   - a dedicated TSIG key (ha-dns-key)
#   - a child zone ha.harman.com with allow-update limited to that key
#   - delegation from harman.com
#
# It intentionally does NOT touch nms.harman.com (owned by InfoScale VCS).
set -euo pipefail

ZONE="ha.harman.com"
MASTER="10.0.0.72"
KEY_NAME="ha-dns-key."
KEY_DIR="/etc/gslb/keys"
NAMED_DIR="/etc/named"
NAMED_CONF="${NAMED_DIR}/named.conf"

echo "[1/5] Generate TSIG key"
mkdir -p "${KEY_DIR}"
if ! compgen -G "${KEY_DIR}/Kha-dns-key.+*.private" > /dev/null; then
    (cd "${KEY_DIR}" && dnssec-keygen -a HMAC-SHA256 -b 256 -n HOST "${KEY_NAME}")
fi
# nsupdate-compatible key file: combine name + base64 secret
SECRET=$(awk '/^Secret:/{print $2}' "${KEY_DIR}"/Kha-dns-key.+*.private | head -1)
cat > "${KEY_DIR}/ha-dns-key.key" <<EOF
key "${KEY_NAME}" {
    algorithm hmac-sha256;
    secret "${SECRET}";
};
EOF
chmod 600 "${KEY_DIR}/ha-dns-key.key"
echo "  key file: ${KEY_DIR}/ha-dns-key.key"

echo "[2/5] Create zone file"
ZONE_FILE="${NAMED_DIR}/zones/${ZONE}.zone"
mkdir -p "$(dirname "${ZONE_FILE}")"
if [ ! -f "${ZONE_FILE}" ]; then
cat > "${ZONE_FILE}" <<EOF
\$TTL 300
@       IN SOA  ns1.${ZONE}. admin.${ZONE}. (
                2026121601 ; serial
                3600       ; refresh
                900        ; retry
                1209600    ; expire
                300 )      ; negative TTL
@       IN NS   ns1.${ZONE}.
ns1     IN A    ${MASTER}
EOF
fi
chown named:named "${ZONE_FILE}" 2>/dev/null || true

echo "[3/5] Add zone + key to named.conf"
cat >> "${NAMED_CONF}" <<EOF

// gslb: dedicated key and child zone
key "${KEY_NAME}" {
    algorithm hmac-sha256;
    secret "${SECRET}";
};
zone "${ZONE}" IN {
    type master;
    file "${ZONE_FILE}";
    allow-update { key "${KEY_NAME}"; };
    allow-query { any; };
};
EOF

echo "[4/5] Delegate from harman.com (manual step)"
echo "  Add to the harman.com zone file on ${MASTER}:"
echo "    ha      IN NS   ns1.ha.harman.com."
echo "    ns1.ha  IN A    ${MASTER}"
echo "  Then increment harman.com serial and reload."

echo "[5/5] Validate and reload"
named-checkconf "${NAMED_CONF}"
named-checkzone "${ZONE}" "${ZONE_FILE}"
systemctl reload named

echo "DONE. Copy ${KEY_DIR}/ha-dns-key.key to each VM as /etc/gslb/ha-dns-key.key (0640 root:gslb)."
