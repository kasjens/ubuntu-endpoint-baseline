#!/usr/bin/env bash
# ubuntu-endpoint-baseline: undo what install.sh set up.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "${SCRIPT_DIR}/lib/common.sh"

UNDO_ONACCESS=0
UNDO_FIREWALL=0
PURGE_CLAMAV=0

usage() {
  cat <<EOF
Usage: sudo ./uninstall.sh [options]

Options (pick at least one):
  --onaccess      Turn off real-time scanning: remove the on-access block from
                  clamd.conf, the clamonacc drop-in and the sysctl file
  --firewall      Disable UFW (rules are kept)
  --purge-clamav  Remove the ClamAV packages (implies --onaccess)
  --all           All of the above
  --dry-run       Print what would be done, change nothing
  -h, --help      Show this help

Turning these off will likely make your device fail endpoint compliance checks.
EOF
}

[[ $# -gt 0 ]] || { usage; exit 1; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --onaccess)     UNDO_ONACCESS=1; shift ;;
    --firewall)     UNDO_FIREWALL=1; shift ;;
    --purge-clamav) PURGE_CLAMAV=1; UNDO_ONACCESS=1; shift ;;
    --all)          UNDO_ONACCESS=1; UNDO_FIREWALL=1; PURGE_CLAMAV=1; shift ;;
    --dry-run)      DRY_RUN=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    *)              usage >&2; die "Unknown option: $1" ;;
  esac
done

require_root "$@"

if [[ $UNDO_ONACCESS == 1 ]]; then
  info "Turning off real-time scanning"
  if systemctl list-unit-files clamav-clamonacc.service >/dev/null 2>&1; then
    run systemctl disable --now clamav-clamonacc || true
  fi
  if [[ -f "$CLAMD_CONF" ]]; then
    if [[ "$DRY_RUN" == 1 ]]; then
      printf '[dry-run] remove on-access settings from %s\n' "$CLAMD_CONF"
    else
      cp -a "$CLAMD_CONF" "${CLAMD_CONF}.bak-$(date +%Y%m%d%H%M%S)"
      clamd_conf_without_onaccess | cat -s > "${CLAMD_CONF}.new"
      mv "${CLAMD_CONF}.new" "$CLAMD_CONF"
    fi
  fi
  run rm -f "$CLAMONACC_DROPIN" "$SYSCTL_FILE"
  run systemctl daemon-reload
  if systemctl is-active -q clamav-daemon; then
    run systemctl restart clamav-daemon
  fi
fi

if [[ $PURGE_CLAMAV == 1 ]]; then
  info "Removing ClamAV packages"
  run env DEBIAN_FRONTEND=noninteractive apt-get purge -y -q clamav clamav-daemon clamav-freshclam clamdscan
  run apt-get autoremove -y -q
fi

if [[ $UNDO_FIREWALL == 1 ]]; then
  info "Disabling UFW"
  run ufw disable
fi

info "Done"
