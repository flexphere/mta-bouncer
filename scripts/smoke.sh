#!/usr/bin/env bash
# scripts/smoke.sh — generic smoke test using testdata/rules.example.json.
#
# Walks every rule in the shipped example, plus a quick openssl
# s_client probe for STARTTLS / implicit TLS.
#
# Usage:
#   ./scripts/smoke.sh                              # uses default addresses
#   HOST=127.0.0.1 PLAIN=2525 TLS=5870 ./scripts/smoke.sh

set -euo pipefail

HOST=${HOST:-127.0.0.1}
PLAIN_PORT=${PLAIN:-2525}
TLS_PORT=${TLS:-5870}
FROM=${FROM:-sender@smoketest.local}

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing dependency: $1" >&2
    exit 1
  }
}
need swaks
need openssl

separator() { printf '\n------------------------------------------------------------\n'; }

echo "==> mta-bouncer smoke test (rules.example.json)"
echo "    host=$HOST plain=$PLAIN_PORT tls=$TLS_PORT from=$FROM"

# code = last non-221 response (i.e. the operation result, not the QUIT reply).
extract_code='
  /^<[-~]\*?[[:space:]]+[0-9]{3}/ && $2 != "221" { c = $2 }
  END { print c }
'

# Cases mirror testdata/rules.example.json.
RCPT_CASES=(
  "notfound@example.com|550"
  "overquota@example.com|552"
  "tempfail@example.com|421"
  "anything@example.com|250"
)
separator
echo "==> RCPT-phase rules (STARTTLS on $PLAIN_PORT)"
for entry in "${RCPT_CASES[@]}"; do
  to=${entry%%|*}
  want=${entry##*|}
  out=$(swaks --quit-after RCPT --server "$HOST:$PLAIN_PORT" --to "$to" --from "$FROM" -tls-optional 2>&1 || true)
  code=$(printf '%s\n' "$out" | awk "$extract_code")
  printf '  %-32s expect=%-3s got=%-3s\n' "$to" "$want" "$code"
done

DATA_CASES=(
  "toolarge@example.com|552"
)
separator
echo "==> DATA-phase rules (body sent then rejected after . )"
for entry in "${DATA_CASES[@]}"; do
  to=${entry%%|*}
  want=${entry##*|}
  out=$(swaks --server "$HOST:$PLAIN_PORT" --to "$to" --from "$FROM" --body "smoke" -tls-optional 2>&1 || true)
  code=$(printf '%s\n' "$out" | awk "$extract_code")
  printf '  %-32s expect=%-3s got=%-3s\n' "$to" "$want" "$code"
done

separator
echo "==> STARTTLS handshake on $PLAIN_PORT"
TIMEOUT=$(command -v timeout >/dev/null 2>&1 && echo "timeout 5" || echo "")
$TIMEOUT openssl s_client -starttls smtp -connect "$HOST:$PLAIN_PORT" \
  -servername "$HOST" -brief </dev/null 2>&1 \
  | grep -E '^(Protocol version|Ciphersuite|Peer certificate|verify error|CONNECTION ESTABLISHED):?' \
  || true

separator
echo "==> Implicit TLS handshake on $TLS_PORT"
$TIMEOUT openssl s_client -connect "$HOST:$TLS_PORT" \
  -servername "$HOST" -brief </dev/null 2>&1 \
  | grep -E '^(Protocol version|Ciphersuite|Peer certificate|verify error|CONNECTION ESTABLISHED):?' \
  || true

separator
echo "smoke complete"
