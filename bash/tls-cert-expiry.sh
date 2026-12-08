#!/usr/bin/env bash
# Checks TLS certificate expiry for a list of endpoints.
# Exit codes: 0 all OK, 1 something expires within WARN days, 2 expired/unreachable.
# --prom writes node_exporter textfile metrics, so expiry can be alerted on in Prometheus/Grafana.
#
#   ./tls-cert-expiry.sh -w 21 example.com api.example.com:8443
#   ./tls-cert-expiry.sh -f endpoints.txt --prom /var/lib/node_exporter/textfile/tls.prom
set -euo pipefail

WARN=30 FILE="" PROM=""
targets=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -w) WARN=$2; shift 2 ;;
    -f) FILE=$2; shift 2 ;;
    --prom) PROM=$2; shift 2 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) targets+=("$1"); shift ;;
  esac
done
if [[ -n $FILE ]]; then
  mapfile -t from_file < <(grep -vE '^\s*(#|$)' "$FILE")
  targets+=("${from_file[@]}")
fi
[[ ${#targets[@]} -gt 0 ]] || { echo "no targets" >&2; exit 64; }

now=$(date +%s) rc=0 metrics=""
printf '%-40s %-12s %6s  %s\n' TARGET EXPIRES DAYS ISSUER
for t in "${targets[@]}"; do
  host=${t%%:*} port=${t##*:}; [[ $port == "$t" ]] && port=443
  cert=$(timeout 10 openssl s_client -connect "$host:$port" -servername "$host" </dev/null 2>/dev/null \
           | openssl x509 -noout -enddate -issuer 2>/dev/null) || cert=""
  if [[ -z $cert ]]; then
    printf '%-40s %-12s %6s  %s\n' "$t" "-" "-" "UNREACHABLE"
    rc=2; metrics+="tls_cert_expiry_days{target=\"$t\"} -1"$'\n'; continue
  fi
  end=$(sed -n 's/^notAfter=//p' <<<"$cert")
  issuer=$(sed -n 's/^issuer=.*CN *= *//p' <<<"$cert")
  days=$(( ($(date -d "$end" +%s) - now) / 86400 ))
  status=""
  if (( days < 0 )); then status=" EXPIRED"; rc=2
  elif (( days <= WARN )); then status=" WARN"; (( rc < 1 )) && rc=1; fi
  printf '%-40s %-12s %6s  %s%s\n' "$t" "$(date -d "$end" +%F)" "$days" "$issuer" "$status"
  metrics+="tls_cert_expiry_days{target=\"$t\"} $days"$'\n'
done

if [[ -n $PROM ]]; then
  # write atomically so node_exporter never reads a half-written file
  { echo "# HELP tls_cert_expiry_days Days until the TLS certificate expires (-1 = unreachable)"
    echo "# TYPE tls_cert_expiry_days gauge"
    printf '%s' "$metrics"; } > "$PROM.tmp" && mv "$PROM.tmp" "$PROM"
fi
exit $rc
