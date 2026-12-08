#!/usr/bin/env bash
# Intune / MDM shell script for macOS: download a .pkg, verify checksum AND Apple signature
# (Team ID), install, and skip if the expected version is already present.
#
#   ./macos-install-signed-pkg.sh <url> <sha256> <team-id> <bundle-receipt-id> <version>
#   e.g. ./macos-install-signed-pkg.sh https://mirror.example.com/agent.pkg 3b1f... ABCDE12345 com.vendor.agent 10.8.2
set -euo pipefail

[[ $# -eq 5 ]] || { echo "usage: $0 <url> <sha256> <team-id> <receipt-id> <version>" >&2; exit 64; }
URL=$1 SHA=$2 TEAM_ID=$3 RECEIPT=$4 VERSION=$5
LOG=/Library/Logs/Microsoft/IntuneScripts/$(basename "$0" .sh).log
mkdir -p "$(dirname "$LOG")"
exec > >(tee -a "$LOG") 2>&1

log() { printf '%s %s\n' "$(date '+%F %T')" "$*"; }

installed=$(pkgutil --pkg-info "$RECEIPT" 2>/dev/null | awk '/^version:/ {print $2}' || true)
if [[ "$installed" == "$VERSION" ]]; then
  log "$RECEIPT $VERSION already installed"
  exit 0
fi

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
pkg="$tmp/package.pkg"
log "downloading $URL"
curl -fsSL --retry 3 -o "$pkg" "$URL"

echo "$SHA  $pkg" | shasum -a 256 -c - >/dev/null || { log "checksum mismatch"; exit 1; }

# Signature must be valid, notarised and from the expected developer
sig=$(pkgutil --check-signature "$pkg")
grep -q "Status: signed by a developer certificate issued by Apple" <<<"$sig" || { log "package not signed"; exit 1; }
grep -q "($TEAM_ID)" <<<"$sig" || { log "unexpected Team ID - expected $TEAM_ID"; exit 1; }
spctl --assess --type install "$pkg" || { log "Gatekeeper rejected the package"; exit 1; }

log "installing (previous version: ${installed:-none})"
installer -pkg "$pkg" -target /
log "installed $RECEIPT $(pkgutil --pkg-info "$RECEIPT" | awk '/^version:/ {print $2}')"
