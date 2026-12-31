#!/bin/sh
# SentinelDiff Linux uninstaller. Run as root.
# Mirrors install-linux.sh: stops and disables the systemd units, removes the
# unit files and deployed code.
#
# Removal is FILE-LIST based, never recursive-force: every file is enumerated
# with find(1), printed to the audit log, and unlinked individually; directories
# are removed bottom-up with rmdir only once empty. A wrong or corrupted root
# path can therefore never cascade outside the tree, every removal is auditable,
# and anything that fails to delete is visible in the final remainder listing.
#
# Evidence preservation doctrine: baseline/, logs/, spool/ are forensic
# evidence and are NEVER deleted unless PURGE=1 is passed in the environment.
# firehol/firewall rules installed by response/setup-linux-firehol.sh are a
# host-level configuration choice and are not reverted here; review them
# separately if the supervised firewall response was ever activated.
set -u
DST=${1:-/opt/anomaly-detection/sentineldiff}

# Guard: refuse obviously dangerous or malformed roots before deleting anything.
case "$DST" in
  ''|'/'|'/opt'|'/opt/'|'/usr'|'/usr/'|'/usr/*'|'/etc'|'/etc/'|'/var'|'/var/'|'/root'|'/root/'|'/home'|'/home/'|*'..'*)
    echo "refusing unsafe deployment root: '$DST'" >&2
    exit 1
    ;;
esac
if [ ! -d "$DST" ]; then
  echo "deployment root $DST does not exist; nothing to remove"
fi

echo '--- stopping services ---'
systemctl stop sentineldiff.service sentineldiff-ebpf.service 2>/dev/null || true
systemctl disable sentineldiff.service sentineldiff-ebpf.service 2>/dev/null || true
rm -f /etc/systemd/system/sentineldiff.service /etc/systemd/system/sentineldiff-ebpf.service
systemctl daemon-reload
systemctl reset-failed 2>/dev/null || true

# residual processes not under systemd (manual runs, bridge helpers,
# monitors, in-flight analysis). Match the deployment path so unrelated
# user processes named similarly elsewhere survive.
pkill -f '[s]entineldiff.py' 2>/dev/null || true
pkill -f '[l]inux-ebpf-bridge.py' 2>/dev/null || true
pkill -f '[d]ovecot_monitor.py' 2>/dev/null || true
# Path-matched strays, but NEVER self/parent: a bare 'pkill -f $DST' matches
# the uninstaller's own command line whenever the root is passed as an
# argument (observed: the script kills itself mid-run).
for pid in $(pgrep -f "$DST" 2>/dev/null); do
  [ "$pid" = "$$" ] && continue
  [ "$pid" = "$PPID" ] && continue
  kill "$pid" 2>/dev/null || true
done
sleep 1

# File-list removal: enumerate, print (audit), unlink individually.
# Directories go bottom-up via rmdir, which refuses non-empty dirs — a
# deletion failure can never hide a surviving subtree.
remove_file_list() {
  root=$1
  [ -d "$root" ] || return 0
  find "$root" \( -type f -o -type l \) -print -exec rm -f {} + 2>/dev/null
  find "$root" -depth -mindepth 1 -type d -empty -print -exec rmdir {} \; 2>/dev/null
}

if [ "${PURGE:-0}" = "1" ]; then
  echo '--- PURGING everything including evidence (file-list) ---'
  remove_file_list "$DST"
  rmdir "$DST" 2>/dev/null || true
  echo "purged; root remaining: $(test -d "$DST" && echo yes || echo no)"
else
  echo '--- removing deployed code (file-list), preserving evidence ---'
  # Evidence subtrees are excluded from enumeration; everything else goes.
  if [ -d "$DST" ]; then
    for entry in "$DST"/*; do
      [ -e "$entry" ] || continue
      case "$(basename "$entry")" in
        baseline|logs|spool) echo "preserved: $entry" ;;
        *) remove_file_list "$entry"; rmdir "$entry" 2>/dev/null || rm -f "$entry" 2>/dev/null || true ;;
      esac
    done
    # top-level loose files not caught by the directory loop
    find "$DST" -maxdepth 1 -type f -print -exec rm -f {} + 2>/dev/null
  fi
  echo "evidence preserved under $DST (baseline/ logs/ spool/); rerun with PURGE=1 to destroy"
fi

echo '--- final state ---'
systemctl list-units --no-pager 'sentineldiff*' 2>/dev/null | grep -i sentinel || echo 'no sentineldiff units remain'
ls "/etc/systemd/system/sentineldiff.service" 2>/dev/null && echo 'WARNING: unit file remains' || echo 'unit files removed'
pgrep -af "$DST" 2>/dev/null && echo 'WARNING: processes remain' || echo 'no processes remain'
if [ -d "$DST" ]; then
  echo "root contents:"
  ls "$DST"
else
  echo "$DST removed entirely"
fi
