#!/usr/bin/env bash
# ubuntu-endpoint-baseline: report firewall and anti-malware status.
# Works without root; run with sudo for a few extra checks.
# Exit code: 0 = all good, 1 = at least one FAIL.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "${SCRIPT_DIR}/lib/common.sh"

FAILS=0
WARNS=0
pass() { printf '  %sPASS%s  %s\n' "$C_GRN" "$C_OFF" "$*"; }
fail() { printf '  %sFAIL%s  %s\n' "$C_RED" "$C_OFF" "$*"; FAILS=$((FAILS + 1)); }
note() { printf '  %sWARN%s  %s\n' "$C_YLW" "$C_OFF" "$*"; WARNS=$((WARNS + 1)); }

svc_check() {
  local unit="$1" label="$2"
  local active enabled
  active="$(systemctl is-active "$unit" 2>/dev/null)"
  enabled="$(systemctl is-enabled "$unit" 2>/dev/null)"
  if [[ "$active" == active && "$enabled" == enabled ]]; then
    pass "$label running, starts at boot"
  elif [[ "$active" == active ]]; then
    note "$label running, but not enabled at boot ($enabled)"
  elif [[ "$active" == activating ]]; then
    note "$label still starting (loading signatures?)"
  else
    fail "$label not running (${active:-unknown})"
  fi
}

echo "Firewall"
if ! command -v ufw >/dev/null; then
  fail "UFW not installed"
else
  if grep -q '^ENABLED=yes' /etc/ufw/ufw.conf 2>/dev/null; then
    pass "UFW enabled (/etc/ufw/ufw.conf)"
  else
    fail "UFW disabled (/etc/ufw/ufw.conf has ENABLED=no)"
  fi
  if [[ $EUID -eq 0 ]]; then
    status="$(ufw status verbose)"
    if grep -q '^Status: active' <<<"$status"; then pass "UFW active"; else fail "UFW not active"; fi
    if grep -q 'deny (incoming)' <<<"$status"; then
      pass "Default incoming policy: deny"
    else
      fail "Default incoming policy is not deny"
    fi
  else
    note "Run with sudo to verify live UFW rules and default policy"
  fi
fi

echo "Anti-malware (ClamAV)"
if ! command -v clamscan >/dev/null; then
  fail "ClamAV not installed"
else
  svc_check clamav-freshclam "Signature updater (clamav-freshclam)"
  daily="$(compgen -G '/var/lib/clamav/daily.c[vl]d' | head -1)"
  if [[ -n "$daily" ]]; then
    age_days=$(( ( $(date +%s) - $(stat -c %Y "$daily") ) / 86400 ))
    if (( age_days <= 3 )); then
      pass "Signatures updated ${age_days} day(s) ago"
    else
      note "Signatures are ${age_days} days old"
    fi
  else
    fail "No virus signatures in /var/lib/clamav"
  fi

  svc_check clamav-daemon "Scanner (clamav-daemon)"
  svc_check clamav-clamonacc "Real-time scanner (clamav-clamonacc)"

  if [[ -r "$CLAMD_CONF" ]] && grep -q '^OnAccessIncludePath' "$CLAMD_CONF"; then
    pass "On-access paths: $(awk '/^OnAccessIncludePath/{print $2}' "$CLAMD_CONF" | paste -sd' ')"
  else
    fail "No OnAccessIncludePath in $CLAMD_CONF (re-run install.sh)"
  fi

  if systemctl show -p ExecStart clamav-clamonacc 2>/dev/null | grep -q -- '--fdpass'; then
    pass "clamonacc passes file handles to clamd (--fdpass)"
  else
    note "clamonacc runs without --fdpass; private files in home folders may not be scanned"
  fi

  if grep -q '^OnAccessPrevention yes' "$CLAMD_CONF" 2>/dev/null; then
    pass "Blocking mode on (OnAccessPrevention yes)"
  else
    note "Notify-only mode (OnAccessPrevention no); compliance checkers may not count this as real-time protection"
  fi

  if [[ -f "$CLAMD_APPARMOR" ]]; then
    if grep -qE '^/usr/sbin/clamd[[:space:]].*attach_disconnected' "$CLAMD_APPARMOR"; then
      pass "AppArmor lets clamd scan files passed by clamonacc (attach_disconnected)"
    else
      fail "AppArmor blocks clamd from scanning files passed by clamonacc (re-run install.sh)"
    fi
    since="$(systemctl show -p ActiveEnterTimestamp --value clamav-daemon 2>/dev/null)"
    if [[ -n "$since" ]]; then
      # Libraries forced in via /etc/ld.so.preload (e.g. Citrix App Protection)
      # are refused at clamd start-up; that is expected and harmless.
      preload_re="$(grep -v '^[[:space:]]*#' /etc/ld.so.preload 2>/dev/null | sed -E 's/[.[\*^$]/\\&/g' | paste -sd'|')"
      denied="$(journalctl -k --since "$since" 2>/dev/null \
        | grep 'apparmor="DENIED".*profile="/usr/sbin/clamd"' \
        | { if [[ -n "$preload_re" ]]; then grep -Ev "name=\"(${preload_re})"; else cat; fi; } \
        | grep -c .)"
      if [[ "${denied:-0}" -gt 0 ]]; then
        note "${denied} AppArmor denial(s) for clamd since it started (journalctl -k | grep clamd)"
      else
        pass "No AppArmor denials for clamd since it started"
      fi
    fi
  fi

  if [[ $EUID -eq 0 && -r /var/log/clamav/clamonacc.log ]]; then
    if grep -q 'watching' /var/log/clamav/clamonacc.log; then
      pass "clamonacc log: $(grep 'watching' /var/log/clamav/clamonacc.log | tail -1)"
    else
      note "clamonacc log has no 'watching' line yet"
    fi
  fi

  limit="$(cat /proc/sys/fs/inotify/max_user_watches)"
  mapfile -t paths < <(awk '/^OnAccessIncludePath/{print $2}' "$CLAMD_CONF" 2>/dev/null)
  if [[ ${#paths[@]} -gt 0 ]]; then
    dirs="$(find "${paths[@]}" -xdev -type d 2>/dev/null | wc -l)"
    if (( dirs < limit )); then
      pass "inotify watches: ${dirs} directories, limit ${limit}"
    else
      fail "inotify watches: ${dirs} directories exceed limit ${limit} (re-run install.sh)"
    fi
  fi
fi

echo
if (( FAILS > 0 )); then
  printf '%s%d check(s) failed%s, %d warning(s)\n' "$C_RED" "$FAILS" "$C_OFF" "$WARNS"
  exit 1
fi
printf '%sAll required checks passed%s, %d warning(s)\n' "$C_GRN" "$C_OFF" "$WARNS"
