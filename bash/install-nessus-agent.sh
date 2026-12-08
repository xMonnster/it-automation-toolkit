#!/usr/bin/env bash
# Installs and links the Tenable Nessus Agent on Linux (Debian/Ubuntu, RHEL/Rocky/Alma, SUSE).
# Designed for Intune Linux scripts, cloud-init or Ansible: idempotent, no secrets on the command line.
#
#   NESSUS_KEY=...           linking key   (read from env so it never shows up in `ps` / shell history)
#   NESSUS_PKG_URL=...       package URL for this distro (internal mirror / blob storage)
#   NESSUS_PKG_SHA256=...    expected checksum of the package
#   NESSUS_GROUPS="linux-servers"   optional agent groups
#   NESSUS_HOST=cloud.tenable.com NESSUS_PORT=443   (defaults)
#
#   sudo -E ./install-nessus-agent.sh
set -euo pipefail

log() { printf '%s [nessus-agent] %s\n' "$(date -Iseconds)" "$*"; }
die() { log "ERROR: $*"; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root"
: "${NESSUS_KEY:?NESSUS_KEY is required}"
: "${NESSUS_PKG_URL:?NESSUS_PKG_URL is required}"
: "${NESSUS_PKG_SHA256:?NESSUS_PKG_SHA256 is required}"
NESSUS_HOST="${NESSUS_HOST:-cloud.tenable.com}"
NESSUS_PORT="${NESSUS_PORT:-443}"
CLI=/opt/nessus_agent/sbin/nessuscli

# shellcheck disable=SC1091
. /etc/os-release
case "${ID_LIKE:-$ID}" in
  *debian*|*ubuntu*) installer=(dpkg -i) ;;
  *rhel*|*fedora*|*centos*) installer=(rpm -Uvh --replacepkgs) ;;
  *suse*) installer=(zypper --non-interactive install --allow-unsigned-rpm) ;;
  *) die "unsupported distribution: $ID" ;;
esac

if [[ -x $CLI ]] && $CLI agent status 2>/dev/null | grep -q "Linked to"; then
  log "already installed and linked - nothing to do"
  exit 0
fi

if [[ ! -x $CLI ]]; then
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  pkg="$tmp/$(basename "${NESSUS_PKG_URL%%\?*}")"
  log "downloading package"
  curl -fsSL --retry 3 -o "$pkg" "$NESSUS_PKG_URL"
  echo "$NESSUS_PKG_SHA256  $pkg" | sha256sum -c --quiet - || die "checksum mismatch - refusing to install"
  log "installing with ${installer[0]}"
  "${installer[@]}" "$pkg"
fi

systemctl enable --now nessusagent
log "linking to $NESSUS_HOST:$NESSUS_PORT"
link_args=(agent link --key="$NESSUS_KEY" --host="$NESSUS_HOST" --port="$NESSUS_PORT" --name="$(hostname -f)")
[[ -n "${NESSUS_GROUPS:-}" ]] && link_args+=(--groups="$NESSUS_GROUPS")
$CLI "${link_args[@]}" >/dev/null
$CLI agent status | grep -q "Linked to" || die "agent did not link"
log "done"
