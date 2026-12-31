#!/bin/sh
# SentinelDiff Linux firewall backend helper.
#
# FireHOL is a static firewall-policy generator. It is useful for baseline
# ingress/egress policy, but it is not a good per-event dynamic blocklist
# mechanism because applying a change normally rebuilds the whole firewall.
# SentinelDiff therefore uses a dedicated nftables table for reversible dynamic
# blocks and can use FireHOL only for the static baseline when the distribution
# packages it.
set -eu

usage() {
  cat <<'EOF'
Usage:
  setup-linux-firehol.sh status
  setup-linux-firehol.sh install [--apply]
  setup-linux-firehol.sh example-config

Notes:
  - status and example-config are read-only.
  - install is a dry-run unless --apply is supplied.
  - Dynamic incident-response blocks should use firewall_response.py, not
    repeated FireHOL rebuilds.
EOF
}

status() {
  echo "firehol: $(command -v firehol 2>/dev/null || echo missing)"
  echo "firewall-cmd: $(command -v firewall-cmd 2>/dev/null || echo missing)"
  echo "nft: $(command -v nft 2>/dev/null || echo missing)"
  echo "iptables: $(command -v iptables 2>/dev/null || echo missing)"
  if command -v systemctl >/dev/null 2>&1; then
    printf 'firewalld service: '; systemctl is-active firewalld 2>/dev/null || echo inactive
  fi
  if command -v rpm >/dev/null 2>&1; then rpm -q firehol 2>/dev/null || true; fi
  if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W firehol 2>/dev/null || true; fi
  if command -v nft >/dev/null 2>&1; then
    echo '--- sentineldiff nft table ---'
    nft list table inet sentineldiff 2>/dev/null || echo 'not present'
  fi
}

install_firehol() {
  apply=0
  [ "${1:-}" = "--apply" ] && apply=1
  if command -v firehol >/dev/null 2>&1; then
    echo "FireHOL already installed: $(command -v firehol)"
    exit 0
  fi
  if command -v apt-get >/dev/null 2>&1; then
    echo 'apt-get update'
    echo 'apt-get install -y firehol'
    if [ "$apply" = 1 ]; then
      apt-get update
      apt-get install -y firehol
    fi
  elif command -v dnf >/dev/null 2>&1; then
    if dnf info firehol >/dev/null 2>&1; then
      echo 'dnf install -y firehol'
      [ "$apply" = 1 ] && dnf install -y firehol
    else
      cat >&2 <<'EOF'
FireHOL is not packaged in the enabled Fedora repositories on this host.
Do not replace the active Fedora firewalld/nftables firewall with an unvetted
source installation as an incident-response shortcut. Use the native dynamic
nftables backend in firewall_response.py, or package/review FireHOL separately.
EOF
      exit 2
    fi
  elif command -v pacman >/dev/null 2>&1; then
    echo 'pacman -S --needed firehol'
    [ "$apply" = 1 ] && pacman -S --needed firehol
  else
    echo 'No supported package manager found for automatic FireHOL installation.' >&2
    exit 2
  fi
  [ "$apply" = 1 ] || echo 'dry-run only; repeat with --apply to install'
}

example_config() {
  cat <<'EOF'
# Example FireHOL baseline only - review before use.
# Do not activate this blindly on a production server; it can lock out SSH.
# SentinelDiff dynamic response blocks do not require FireHOL and are stored in
# the dedicated "inet sentineldiff" nftables table.

version 6

# Adjust this management source before considering activation.
management_net="192.0.2.10/32"

interface any world
    policy drop
    protection strong
    server ssh accept src "$management_net"
    server icmp accept
    client all accept

# The policy above is intentionally restrictive. Real servers normally need
# explicit service entries such as:
#   server https accept
#   server imaps accept
#   server smtp accept
EOF
}

case "${1:-}" in
  status) status ;;
  install) shift; install_firehol "${1:-}" ;;
  example-config) example_config ;;
  *) usage; exit 2 ;;
esac
