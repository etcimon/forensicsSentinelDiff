#!/bin/sh
# Install/update SentinelDiff and its optional Linux eBPF producer.
# Existing baseline/, logs/, spool/ state is intentionally preserved.
set -eu
SRC=${1:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}
DST=${2:-/opt/anomaly-detection/sentineldiff}
mkdir -p "$DST/packaging" "$DST/baseline" "$DST/logs" "$DST/spool" "$DST/response" "$DST/docs"
cp "$SRC/sentineldiff.py" "$DST/sentineldiff.py"
[ ! -f "$SRC/investigate.py" ] || cp "$SRC/investigate.py" "$DST/investigate.py"
[ ! -f "$SRC/routine_analysis.py" ] || cp "$SRC/routine_analysis.py" "$DST/routine_analysis.py"
[ ! -f "$SRC/analysis_retention.py" ] || cp "$SRC/analysis_retention.py" "$DST/analysis_retention.py"
[ ! -f "$SRC/sqlite_query_log.py" ] || cp "$SRC/sqlite_query_log.py" "$DST/sqlite_query_log.py"
[ ! -f "$SRC/postgres_mirror.py" ] || cp "$SRC/postgres_mirror.py" "$DST/postgres_mirror.py"
[ ! -f "$SRC/db_backend.py" ] || cp "$SRC/db_backend.py" "$DST/db_backend.py"
[ ! -f "$SRC/requirements-optional.txt" ] || cp "$SRC/requirements-optional.txt" "$DST/requirements-optional.txt"
[ ! -f "$SRC/process_walker.py" ] || cp "$SRC/process_walker.py" "$DST/process_walker.py"
[ ! -f "$SRC/packet_probe.py" ] || cp "$SRC/packet_probe.py" "$DST/packet_probe.py"
[ ! -f "$SRC/traffic_stats.py" ] || cp "$SRC/traffic_stats.py" "$DST/traffic_stats.py"
[ ! -f "$SRC/traffic_review.py" ] || cp "$SRC/traffic_review.py" "$DST/traffic_review.py"
[ ! -f "$SRC/process_privilege.py" ] || cp "$SRC/process_privilege.py" "$DST/process_privilege.py"
[ ! -f "$SRC/process_integrity.py" ] || cp "$SRC/process_integrity.py" "$DST/process_integrity.py"
[ ! -f "$SRC/dovecot_monitor.py" ] || cp "$SRC/dovecot_monitor.py" "$DST/dovecot_monitor.py"
[ ! -f "$SRC/window_activity.py" ] || cp "$SRC/window_activity.py" "$DST/window_activity.py"
[ ! -f "$SRC/ip_intel.py" ] || cp "$SRC/ip_intel.py" "$DST/ip_intel.py"
[ ! -f "$SRC/local_ipdb.py" ] || cp "$SRC/local_ipdb.py" "$DST/local_ipdb.py"
[ ! -f "$SRC/classification-config.json" ] || cp "$SRC/classification-config.json" "$DST/classification-config.json"
if [ -f "$DST/config.json" ]; then
  cp "$DST/config.json" "$DST/config.json.pre-update"
fi
[ ! -f "$SRC/config.json" ] || cp "$SRC/config.json" "$DST/config.json"
chmod 755 "$DST/sentineldiff.py"
[ ! -f "$DST/dovecot_monitor.py" ] || chmod 755 "$DST/dovecot_monitor.py"
[ ! -f "$DST/investigate.py" ] || chmod 755 "$DST/investigate.py"
[ ! -f "$DST/process_walker.py" ] || chmod 755 "$DST/process_walker.py"
[ ! -f "$DST/packet_probe.py" ] || chmod 755 "$DST/packet_probe.py"
[ ! -f "$DST/traffic_stats.py" ] || chmod 755 "$DST/traffic_stats.py"
if [ -d "$SRC/response" ]; then cp -R "$SRC"/response/. "$DST/response/"; chmod 755 "$DST/response/firewall_response.py" "$DST/response/setup-linux-firehol.sh" 2>/dev/null || true; fi
if [ -d "$SRC/docs" ]; then cp -R "$SRC"/docs/. "$DST/docs/"; fi
[ ! -f "$SRC/AGENTS.md" ] || cp "$SRC/AGENTS.md" "$DST/AGENTS.md"
[ ! -f "$SRC/AGENTS-policy-runtime.md" ] || cp "$SRC/AGENTS-policy-runtime.md" "$DST/AGENTS-policy-runtime.md"
[ ! -f "$SRC/README.md" ] || cp "$SRC/README.md" "$DST/README.md"
cp "$SRC/packaging/sentineldiff.service" /etc/systemd/system/sentineldiff.service
if [ ! -f "$DST/postgres-mirror.env" ]; then
  printf '%s
' '# Optional environment secrets for postgresql_mirrors env:NAME references.' '# Example: SENTINELDIFF_PG_INGEST_PASSWORD=replace-me' > "$DST/postgres-mirror.env"
  chmod 600 "$DST/postgres-mirror.env" 2>/dev/null || true
fi
cp "$SRC/packaging/sentineldiff-ebpf.service" /etc/systemd/system/sentineldiff-ebpf.service
cp "$SRC/packaging/linux-ebpf-bridge.py" "$DST/packaging/linux-ebpf-bridge.py"
cp "$SRC/packaging/sentineldiff-ebpf.bt" "$DST/packaging/sentineldiff-ebpf.bt"
chmod 755 "$DST/packaging/linux-ebpf-bridge.py"
python3 - "$DST/config.json" <<'PYPGCHECK' || true
import importlib.util,json,sys
try:
    cfg=json.load(open(sys.argv[1]))
except Exception:
    cfg={}
pg=cfg.get('postgresql_mirrors') if isinstance(cfg.get('postgresql_mirrors'),dict) else {}
if pg.get('enabled') and not importlib.util.find_spec('psycopg'):
    print('WARNING: postgresql_mirrors.enabled is true but psycopg is not installed; install requirements-optional.txt for mirroring', file=sys.stderr)
PYPGCHECK
python3 "$DST/sentineldiff.py" --root "$DST" --integrity-baseline >/dev/null 2>&1 || true
systemctl daemon-reload
systemctl enable sentineldiff.service sentineldiff-ebpf.service
systemctl restart sentineldiff-ebpf.service || true
systemctl restart sentineldiff.service
sleep 3
echo '--- sentineldiff ---'
systemctl --no-pager --full status sentineldiff.service | sed -n '1,12p' || true
echo '--- sentineldiff-ebpf ---'
systemctl --no-pager --full status sentineldiff-ebpf.service | sed -n '1,16p' || true
