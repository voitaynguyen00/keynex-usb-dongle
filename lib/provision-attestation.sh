#!/usr/bin/env bash
#
# provision-attestation.sh — generate FRESH v2 FIDO attestation material and
# provision it into a KeyNex v2.x device over CCID via the canokey admin
# applet.
#
# Policy (v2.0.1): nothing is reused from v1. This script creates a new
# KeyNex v2 attestation root CA and a new per-batch attestation key/cert.
#
# What it does:
#   1. Generates (once, idempotent) under keys/v2-attestation/:
#        root-key.pem / root-cert.pem          — KeyNex v2 Attestation Root CA
#        att-key.pem  / att-cert.der           — batch attestation key + cert
#      The attestation cert carries the id-fido-gen-ce-aaguid extension
#      (1.3.6.1.4.1.45724.1.1.4) with the KeyNex AAGUID, OU=Authenticator
#      Attestation, CA:FALSE — as required by the FIDO conformance tools.
#   2. Writes the key + cert to the device via admin applet APDUs:
#        VERIFY (0x20, PIN default 123456)
#        WRITE_FIDO_PRIVATE_KEY (0x01)
#        WRITE_FIDO_CERT (0x02)
#   3. Prints the base64 DER of root-cert.pem for
#      docs/keynex-metadata-statement.json -> attestationRootCertificates.
#
# Requirements: openssl, opensc-tool (brew install opensc), device plugged in.
# NEVER commit keys/ to git (the directory is untracked by convention).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

AAGUID_HEX="0076631bd4a0427f57730ec71c9e0279"
OUT="keys/v2-attestation"
ADMIN_PIN="${KEYNEX_ADMIN_PIN:-123456}"

RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'
info() { echo -e "${CYAN}==> $*${NC}"; }
ok()   { echo -e "${GREEN}OK  $*${NC}"; }
die()  { echo -e "${RED}ERR $*${NC}" >&2; exit 1; }

command -v openssl >/dev/null || die "openssl not found"
command -v opensc-tool >/dev/null || die "opensc-tool not found (brew install opensc)"

# ── 1. Generate v2 attestation material (skip if it already exists) ─────────
mkdir -p "$OUT"

if [[ -f "$OUT/att-key.pem" ]]; then
    info "Reusing existing v2 material in $OUT (delete the dir to regenerate)"
else
    info "Generating KeyNex v2 attestation root CA + batch cert"

    openssl ecparam -genkey -name prime256v1 -noout -out "$OUT/root-key.pem"
    openssl req -new -x509 -key "$OUT/root-key.pem" -out "$OUT/root-cert.pem" \
        -days 7300 -sha256 \
        -subj "/C=US/O=KeyNex/CN=KeyNex v2 Attestation Root CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"

    openssl ecparam -genkey -name prime256v1 -noout -out "$OUT/att-key.pem"
    openssl req -new -key "$OUT/att-key.pem" -out "$OUT/att.csr" \
        -subj "/C=US/O=KeyNex/OU=Authenticator Attestation/CN=KeyNex v2 Batch 1"

    # id-fido-gen-ce-aaguid: OCTET STRING wrapping the 16-byte AAGUID
    cat > "$OUT/att-ext.cnf" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
1.3.6.1.4.1.45724.1.1.4 = ASN1:FORMAT:HEX,OCTETSTRING:${AAGUID_HEX}
EOF
    openssl x509 -req -in "$OUT/att.csr" -CA "$OUT/root-cert.pem" \
        -CAkey "$OUT/root-key.pem" -CAcreateserial -days 7300 -sha256 \
        -extfile "$OUT/att-ext.cnf" -out "$OUT/att-cert.pem"
    openssl x509 -in "$OUT/att-cert.pem" -outform DER -out "$OUT/att-cert.der"
    rm -f "$OUT/att.csr" "$OUT/att-ext.cnf"

    ok "Generated: root CA + attestation cert (AAGUID ${AAGUID_HEX})"
fi

# 32-byte raw private scalar for WRITE_FIDO_PRIVATE_KEY
PRIV_HEX=$(openssl ec -in "$OUT/att-key.pem" -text -noout 2>/dev/null |
    awk '/priv:/{f=1;next} /pub:/{f=0} f' | tr -d ' :\n')
PRIV_HEX=${PRIV_HEX: -64}   # strip potential leading 00 padding byte
[[ ${#PRIV_HEX} -eq 64 ]] || die "could not extract 32-byte private key"

CERT_HEX=$(xxd -p "$OUT/att-cert.der" | tr -d '\n')
CERT_LEN=$(( ${#CERT_HEX} / 2 ))
info "Attestation cert: ${CERT_LEN} bytes DER"

# ── 2. Provision over CCID ──────────────────────────────────────────────────
info "Looking for KeyNex CCID reader"
opensc-tool --list-readers | grep -qi keynex || die "No KeyNex reader found — is the device plugged in and running v2 firmware?"

PIN_HEX=$(printf '%s' "$ADMIN_PIN" | xxd -p | tr -d '\n')
PIN_LEN=$(printf '%02x' $(( ${#PIN_HEX} / 2 )))

apdu() {
    local desc="$1"; shift
    local resp
    resp=$(opensc-tool -s "$1" 2>&1 | tail -1)
    [[ "$resp" == *"90 00"* ]] || die "$desc failed: $resp"
    ok "$desc"
}

apdu "SELECT admin applet"      "00 A4 04 00 05 F0 00 00 00 00"
apdu "VERIFY admin PIN"         "00 20 00 00 ${PIN_LEN} ${PIN_HEX}"
apdu "WRITE_FIDO_PRIVATE_KEY"   "00 01 00 00 20 ${PRIV_HEX}"

# Cert: use an extended-length APDU (canokey-core CCID supports extended Lc)
LC3=$(printf '%06x' "$CERT_LEN")
apdu "WRITE_FIDO_CERT"          "00 02 00 00 ${LC3:0:2} ${LC3:2:2} ${LC3:4:2} ${CERT_HEX}"

# ── 3. Metadata statement snippet ────────────────────────────────────────────
echo
info "Update docs/keynex-metadata-statement.json:"
echo '  "attestationRootCertificates": ['
echo -n '    "'
openssl x509 -in "$OUT/root-cert.pem" -outform DER | base64 | tr -d '\n'
echo '"'
echo '  ]'
echo
ok "Provisioning complete. Verify with a makeCredential (attestation must chain to the new root)."
