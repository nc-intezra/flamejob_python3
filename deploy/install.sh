#!/usr/bin/env bash
# Install flamejob into /opt/flamejob (Debian/Ubuntu, systemd). Run as root:
#
#   deploy/install.sh server        control plane
#   deploy/install.sh agent         GPU worker
#
# Re-running upgrades the code and never touches existing keys or configuration.
set -euo pipefail

ROLE=${1:-}
PREFIX=${PREFIX:-/opt/flamejob}
SRC=$(cd "$(dirname "$0")/.." && pwd)
case "$ROLE" in server | agent) ;; *) sed -n '2,8p' "$0"; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }

PY=${PYTHON:-python3}
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 10))' ||
  { echo "flamejob needs Python 3.10 or newer (set PYTHON=...)" >&2; exit 1; }
command -v hashcat >/dev/null || echo "note: hashcat is not on PATH yet"

# Both roles can share one machine and one virtualenv.
[ -x "$PREFIX/bin/python" ] || "$PY" -m venv "$PREFIX"
"$PREFIX/bin/pip" install --quiet --upgrade "flamejob[$ROLE,tui] @ file://$SRC"
ln -sf "$PREFIX/bin/fj" "$PREFIX/bin/flamejob-tui" /usr/local/bin/

add_user() {
  getent passwd "$1" >/dev/null ||
    useradd --system --user-group --home-dir "/var/lib/$1" --shell /usr/sbin/nologin "$1"
  install -d -o "$1" -g "$1" -m 750 "/etc/$1" "/var/lib/$1"
}

if [ "$ROLE" = server ]; then
  add_user flamejob
  C=/etc/flamejob
  for key in jwt plain; do
    [ -f "$C/$key.key" ] || (umask 077; "$PY" -c 'import secrets; print(secrets.token_hex(32))' >"$C/$key.key")
  done
  if [ ! -f "$C/flamejob.toml" ]; then
    (umask 077; sed "s/CHANGE-ME/$(cat "$C/jwt.key")/" "$SRC/deploy/flamejob.toml.example" >"$C/flamejob.toml")
  fi
  chown flamejob:flamejob "$C"/*
  NEXT="Point [database].dsn in $C/flamejob.toml at PostgreSQL 16+, then:
  systemctl start flamejob-server
The first start creates the 'superadmin' account and logs its password once:
  journalctl -u flamejob-server | grep superadmin"
else
  add_user flamejob-agent
  C=/etc/flamejob-agent
  [ -f "$C/agent.env" ] || install -o flamejob-agent -g flamejob-agent -m 640 "$SRC/deploy/agent.env.example" "$C/agent.env"
  ln -sf "$PREFIX/bin/fj-agent" /usr/local/bin/
  NEXT="Set FJ_AGENT_SERVER and a one-time FJ_AGENT_CLAIM_TOKEN in $C/agent.env, then:
  systemctl start flamejob-agent"
fi

UNIT=flamejob-$ROLE.service
sed "s#/opt/flamejob#$PREFIX#" "$SRC/deploy/$UNIT" >"/etc/systemd/system/$UNIT"
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable "$UNIT"
fi
echo "Installed flamejob $ROLE ($("$PREFIX/bin/fj" --version))."
echo "$NEXT"
