#!/usr/bin/env bash
# ubuntu-endpoint-baseline: firewall + anti-malware with real-time scanning.
# Safe to re-run: every step checks or replaces its own configuration.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "${SCRIPT_DIR}/lib/common.sh"

DO_FIREWALL=1
DO_CLAMAV=1
PREVENTION=yes
QUARANTINE_DIR="/root/quarantine"
ONACCESS_PATHS=()
EXTRA_EXCLUDES=()
# Busy folders inside each home directory that are skipped by real-time
# scanning. With blocking on, scanning these would slow the desktop down.
HOME_EXCLUDES=(.cache .local/share/Trash .mozilla snap
               .config/google-chrome .config/chromium .config/Code)

usage() {
  cat <<EOF
Usage: sudo ./install.sh [options]

Sets up a basic Ubuntu endpoint baseline:
  * UFW firewall: deny incoming, allow outgoing, enabled at boot
  * ClamAV: automatic signature updates, clamd scanner, and
    real-time (on-access) scanning with clamonacc

Options:
  --path DIR          Directory to scan on access (repeatable, default: /home)
  --exclude DIR       Extra directory to skip on access (repeatable)
  --notify-only       Scan and quarantine, but don't hold file access until
                      the scan finishes (OnAccessPrevention no). Lighter, but
                      compliance checkers may not count it as real-time protection.
  --quarantine DIR    Where infected files are moved (default: /root/quarantine)
  --no-firewall       Skip the firewall step
  --no-clamav         Skip the ClamAV step
  --dry-run           Print what would be done, change nothing
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --path)        [[ $# -ge 2 ]] || die "--path needs a directory"; ONACCESS_PATHS+=("$2"); shift 2 ;;
    --exclude)     [[ $# -ge 2 ]] || die "--exclude needs a directory"; EXTRA_EXCLUDES+=("$2"); shift 2 ;;
    --notify-only) PREVENTION=no; shift ;;
    --quarantine)  [[ $# -ge 2 ]] || die "--quarantine needs a directory"; QUARANTINE_DIR="$2"; shift 2 ;;
    --no-firewall) DO_FIREWALL=0; shift ;;
    --no-clamav)   DO_CLAMAV=0; shift ;;
    --dry-run)     DRY_RUN=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)             usage >&2; die "Unknown option: $1" ;;
  esac
done
[[ ${#ONACCESS_PATHS[@]} -gt 0 ]] || ONACCESS_PATHS=(/home)

require_root "$@"
require_ubuntu

for p in "${ONACCESS_PATHS[@]}"; do
  [[ "$p" == /* ]] || die "--path must be absolute: $p"
  [[ -d "$p" ]]    || die "--path does not exist: $p"
done
for p in "${EXTRA_EXCLUDES[@]}"; do
  [[ "$p" == /* ]] || die "--exclude must be absolute: $p"
done

APT_UPDATED=0
apt_install() {
  local missing=()
  for pkg in "$@"; do
    dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed' || missing+=("$pkg")
  done
  [[ ${#missing[@]} -eq 0 ]] && return 0
  if [[ $APT_UPDATED == 0 ]]; then
    run apt-get update -q
    APT_UPDATED=1
  fi
  info "Installing: ${missing[*]}"
  run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${missing[@]}"
}

# --------------------------------------------------------------------------
setup_firewall() {
  info "Firewall (UFW)"
  apt_install ufw

  # Avoid locking yourself out: if an SSH server listens on a non-loopback
  # address, allow it before switching on deny-incoming.
  if ss -Htln 'sport = :22' 2>/dev/null | awk '{print $4}' | grep -Evq '^(127\.|\[::1\]|\[::ffff:127\.)'; then
    warn "SSH server is reachable from the network; allowing port 22 so you are not locked out"
    if ufw app info OpenSSH >/dev/null 2>&1; then
      run ufw allow OpenSSH
    else
      run ufw allow 22/tcp
    fi
  fi

  run ufw default deny incoming
  run ufw default allow outgoing
  run ufw --force enable
  run systemctl enable ufw
}

# --------------------------------------------------------------------------
wait_for_signatures() {
  [[ "$DRY_RUN" == 1 ]] && return 0
  local i
  for i in $(seq 1 60); do
    if compgen -G '/var/lib/clamav/main.c[vl]d' >/dev/null && compgen -G '/var/lib/clamav/daily.c[vl]d' >/dev/null; then
      return 0
    fi
    [[ $i == 1 ]] && info "Waiting for freshclam to download virus signatures (up to 5 min)..."
    sleep 5
  done
  die "No ClamAV signatures in /var/lib/clamav after 5 minutes. Check: journalctl -u clamav-freshclam"
}

ensure_inotify_headroom() {
  # clamonacc places one inotify watch per directory under the scanned paths.
  local limit dirs wanted
  limit="$(cat /proc/sys/fs/inotify/max_user_watches)"
  # unreadable dirs (e.g. FUSE mounts) make find exit non-zero; the count is still useful
  dirs="$( { find "${ONACCESS_PATHS[@]}" -xdev -type d 2>/dev/null || true; } | wc -l)"
  info "Directories to watch: ${dirs} (inotify limit: ${limit})"
  if (( dirs * 2 > limit )); then
    wanted=524288
    (( dirs * 2 > wanted )) && wanted=$(( dirs * 2 ))
    warn "Raising fs.inotify.max_user_watches to ${wanted}"
    write_file "$SYSCTL_FILE" <<EOF
# Managed by ${BASELINE_ID}: room for clamonacc directory watches
fs.inotify.max_user_watches = ${wanted}
EOF
    run sysctl -q --system
  fi
}

fix_apparmor() {
  # clamonacc --fdpass hands clamd open file descriptors. Ubuntu's clamd
  # AppArmor profile rejects those as "disconnected path" unless the profile
  # has the attach_disconnected flag, so most real-time scans silently fail.
  [[ -f "$CLAMD_APPARMOR" ]] || return 0
  if grep -qE '^/usr/sbin/clamd[[:space:]].*attach_disconnected' "$CLAMD_APPARMOR"; then
    info "AppArmor: clamd profile already allows passed file handles"
    return 0
  fi
  if ! grep -qE '^/usr/sbin/clamd[[:space:]]*\{' "$CLAMD_APPARMOR"; then
    warn "AppArmor: unexpected clamd profile header, not changed. Add flags=(attach_disconnected) by hand."
    return 0
  fi
  info "AppArmor: allowing clamd to scan passed file handles (attach_disconnected)"
  run install -d -m 0755 /var/backups
  run cp -a "$CLAMD_APPARMOR" "/var/backups/usr.sbin.clamd.$(date +%Y%m%d%H%M%S)"
  run sed -i -E 's#^(/usr/sbin/clamd)[[:space:]]*\{#\1 flags=(attach_disconnected) {#' "$CLAMD_APPARMOR"
  if [[ -d /sys/kernel/security/apparmor ]]; then
    run apparmor_parser -r "$CLAMD_APPARMOR"
  fi
}

configure_onaccess() {
  local block p home rel
  block="${BLOCK_BEGIN}"$'\n'"# Real-time (on-access) scanning. Re-run install.sh to change."
  for p in "${ONACCESS_PATHS[@]}"; do
    block+=$'\n'"OnAccessIncludePath ${p}"
  done
  # Literal per-user paths work on every ClamAV version. New users: re-run.
  for home in /home/*/; do
    home="${home%/}"
    [[ -d "$home" ]] || continue
    for rel in "${HOME_EXCLUDES[@]}"; do
      [[ -d "${home}/${rel}" ]] && block+=$'\n'"OnAccessExcludePath ${home}/${rel}"
    done
  done
  for p in "${EXTRA_EXCLUDES[@]}"; do
    block+=$'\n'"OnAccessExcludePath ${p}"
  done
  block+=$'\n'"OnAccessExcludeUname clamav"
  block+=$'\n'"OnAccessExcludeRootUID yes"
  block+=$'\n'"OnAccessPrevention ${PREVENTION}"
  block+=$'\n'"OnAccessExtraScanning yes"
  block+=$'\n'"${BLOCK_END}"

  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] set on-access block in %s:\n%s\n' "$CLAMD_CONF" "$block" | sed 's/^/    /'
  else
    [[ -f "$CLAMD_CONF" ]] || die "$CLAMD_CONF not found"
    cp -a "$CLAMD_CONF" "${CLAMD_CONF}.bak-$(date +%Y%m%d%H%M%S)"
    { clamd_conf_without_onaccess; printf '\n%s\n' "$block"; } > "${CLAMD_CONF}.new"
    # collapse runs of blank lines left behind by earlier edits
    cat -s "${CLAMD_CONF}.new" > "$CLAMD_CONF"
    rm -f "${CLAMD_CONF}.new"
  fi

  # --fdpass lets clamd (running as user clamav) scan files it cannot open
  # itself, such as everything in a private home directory.
  run install -d -m 0700 "$QUARANTINE_DIR"
  write_file "$CLAMONACC_DROPIN" <<EOF
# Managed by ${BASELINE_ID}
[Service]
ExecStart=
ExecStart=/usr/sbin/clamonacc -F --fdpass --log=/var/log/clamav/clamonacc.log --move=${QUARANTINE_DIR}
EOF
}

setup_clamav() {
  info "Anti-malware (ClamAV)"
  apt_install clamav clamav-daemon clamav-freshclam

  run systemctl enable --now clamav-freshclam
  wait_for_signatures

  ensure_inotify_headroom
  fix_apparmor
  configure_onaccess

  run systemctl daemon-reload
  run systemctl enable clamav-daemon
  run systemctl restart clamav-daemon
  run systemctl enable clamav-clamonacc
  run systemctl restart clamav-clamonacc
}

# --------------------------------------------------------------------------
[[ "$DRY_RUN" == 1 ]] && info "Dry run: nothing will be changed"
[[ $DO_FIREWALL == 1 ]] && setup_firewall
[[ $DO_CLAMAV == 1 ]] && setup_clamav

if [[ "$DRY_RUN" == 1 ]]; then
  info "Dry run finished"
else
  info "Done. Checking status (clamd can take a minute to load signatures)..."
  sleep 5
  "${SCRIPT_DIR}/check.sh" || true
fi
