# shellcheck shell=bash
# shellcheck disable=SC2034  # constants here are used by the scripts that source this file
# Shared helpers for ubuntu-endpoint-baseline scripts.

BASELINE_ID="ubuntu-endpoint-baseline"
CLAMD_CONF="/etc/clamav/clamd.conf"
CLAMONACC_DROPIN_DIR="/etc/systemd/system/clamav-clamonacc.service.d"
CLAMONACC_DROPIN="${CLAMONACC_DROPIN_DIR}/${BASELINE_ID}.conf"
SYSCTL_FILE="/etc/sysctl.d/60-${BASELINE_ID}.conf"
CLAMD_APPARMOR="/etc/apparmor.d/usr.sbin.clamd"
BLOCK_BEGIN="# BEGIN ${BASELINE_ID}"
BLOCK_END="# END ${BASELINE_ID}"

DRY_RUN="${DRY_RUN:-0}"

if [[ -t 1 ]]; then
  C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YLW=$'\e[33m'; C_BLU=$'\e[34m'; C_OFF=$'\e[0m'
else
  C_RED=""; C_GRN=""; C_YLW=""; C_BLU=""; C_OFF=""
fi

info() { printf '%s==>%s %s\n' "$C_BLU" "$C_OFF" "$*"; }
warn() { printf '%sWARN:%s %s\n' "$C_YLW" "$C_OFF" "$*" >&2; }
die()  { printf '%sERROR:%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; exit 1; }
ok()   { printf '%sOK:%s %s\n' "$C_GRN" "$C_OFF" "$*"; }

# Run a command, or only print it in dry-run mode.
run() {
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

# Write stdin to a file (mode 0644), or show what would be written in dry-run mode.
write_file() {
  local target="$1" content
  content="$(cat)"
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] write %s:\n%s\n' "$target" "$content" | sed 's/^/    /'
  else
    install -d -m 0755 "$(dirname "$target")"
    printf '%s\n' "$content" > "$target"
    chmod 0644 "$target"
  fi
}

require_root() {
  [[ "$DRY_RUN" == 1 ]] && return 0
  [[ $EUID -eq 0 ]] || die "Run as root, e.g.: sudo $0 $*"
}

require_ubuntu() {
  [[ -r /etc/os-release ]] || die "Cannot read /etc/os-release"
  # shellcheck disable=SC1091
  . /etc/os-release
  if [[ "${ID:-}" != "ubuntu" && "${ID_LIKE:-}" != *ubuntu* ]]; then
    die "This script targets Ubuntu (found: ${PRETTY_NAME:-unknown})"
  fi
}

# Remove the managed block, and on-access keys this project owns, from clamd.conf.
# Prints the cleaned config on stdout.
clamd_conf_without_onaccess() {
  sed -e "/^${BLOCK_BEGIN}\$/,/^${BLOCK_END}\$/d" \
      -e '/^OnAccess\(IncludePath\|ExcludePath\|ExcludeUname\|ExcludeRootUID\|Prevention\|ExtraScanning\)[[:space:]]/d' \
      "$CLAMD_CONF"
}
