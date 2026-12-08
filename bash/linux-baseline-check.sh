#!/usr/bin/env bash
# shellcheck disable=SC2016  # check() expressions are single-quoted on purpose and evaluated later
# Read-only security baseline check for Linux servers (subset of CIS benchmark items that
# most often fail audits). Changes nothing; prints PASS/FAIL and exits 1 if anything fails.
#   sudo ./linux-baseline-check.sh            human-readable
#   sudo ./linux-baseline-check.sh --json     for a pipeline / SIEM
set -uo pipefail

JSON=false; [[ "${1:-}" == "--json" ]] && JSON=true
# Without root, unreadable files (/etc/shadow, sshd -T) would look like "no findings" - refuse instead.
[[ $EUID -eq 0 ]] || { echo "run as root (read-only, but needs to read /etc/shadow and sshd config)" >&2; exit 64; }
results=() failed=0

sshd_value() { sshd -T 2>/dev/null | awk -v k="$1" '$1 == k {print $2}'; }
export -f sshd_value

check() { # check <id> <description> <bash expression> - evaluated lazily, errors count as FAIL
  local id=$1 desc=$2 expr=$3
  if bash -o pipefail -c "$expr" >/dev/null 2>&1; then results+=("$id|PASS|$desc")
  else results+=("$id|FAIL|$desc"); failed=$((failed + 1)); fi
}

check SSH-01 "SSH root login disabled"            'test "$(sshd_value permitrootlogin)" = no'
check SSH-02 "SSH password authentication off"    'test "$(sshd_value passwordauthentication)" = no'
check SSH-03 "SSH MaxAuthTries <= 4"              'test "$(sshd_value maxauthtries)" -le 4'
check ACC-01 "Only root has UID 0"                'test "$(awk -F: '"'"'$3 == 0'"'"' /etc/passwd | wc -l)" -eq 1'
check ACC-02 "No accounts with empty passwords"   'out=$(awk -F: '"'"'$2 == ""'"'"' /etc/shadow) && test -z "$out"'
check FS-01  "No world-writable files in /etc"    'test -z "$(find /etc -xdev -type f -perm -0002 -print -quit)"'
check FS-02  "/tmp mounted with noexec"           'grep -qE "\s/tmp\s.*noexec" /proc/mounts'
check NET-01 "IP forwarding disabled"             'test "$(sysctl -n net.ipv4.ip_forward)" = 0'
check NET-02 "Firewall active"                    'systemctl is-active -q firewalld || ufw status | grep -q "Status: active" || nft list ruleset | grep -q hook'
check UPD-01 "Automatic security updates enabled" 'systemctl is-enabled -q unattended-upgrades || systemctl is-enabled -q dnf-automatic.timer'
check LOG-01 "auditd running"                     'systemctl is-active -q auditd'
check TIME-01 "Time synchronised"                 'timedatectl show -p NTPSynchronized --value | grep -q yes'

if $JSON; then
  printf '{"host":"%s","failed":%d,"checks":[' "$(hostname -f)" "$failed"
  for i in "${!results[@]}"; do
    IFS='|' read -r id st desc <<<"${results[$i]}"
    printf '%s{"id":"%s","status":"%s","check":"%s"}' "$([[ $i -gt 0 ]] && echo ,)" "$id" "$st" "$desc"
  done
  echo ']}'
else
  for r in "${results[@]}"; do IFS='|' read -r id st desc <<<"$r"; printf '%-8s %-5s %s\n' "$id" "$st" "$desc"; done
  echo "---"; echo "$failed check(s) failed"
fi
[[ $failed -eq 0 ]]
