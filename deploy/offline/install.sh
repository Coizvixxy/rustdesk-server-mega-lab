#!/usr/bin/env bash
# One-click, offline install of RustDesk Mega on a Linux server with systemd.
#
#   sudo ./install.sh                 # install (or upgrade) with the defaults
#   sudo ./install.sh --relay rd.example.com
#   sudo ./install.sh --uninstall     # stop and remove; data is kept
#
# What it does:
#   1. installs a dedicated Docker engine under /opt/rustdesk-runtime, as the systemd
#      service rustdesk-engine (no bridge, no NAT rules, nothing else on the host changes),
#      unless a Docker is already running on the host (--docker system);
#   2. loads the server image and starts hbbs and hbbr on the host network, under
#      /opt/rustdesk-docker, with `rd compose` to manage them;
#   3. installs the kenny dashboard (rustdesk-kenny.service, port 21120) and the daily
#      report (rustdesk-export.timer).
#
# Everything comes from this directory; the server does not need Internet access.
set -euo pipefail

BUNDLE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(cat "$BUNDLE/VERSION" 2>/dev/null || echo unknown)"
DIR=/opt/rustdesk-docker
RUNTIME=/opt/rustdesk-runtime
PROJECT=rustdesk-docker
NAME_HBBS="$PROJECT-hbbs-1"
NAME_HBBR="$PROJECT-hbbr-1"
UNIT_DIR=/etc/systemd/system
ENGINE_UNIT="$UNIT_DIR/rustdesk-engine.service"
ENGINE_SOCK=unix:///run/rustdesk-engine.sock
CLI_PLUGINS=/usr/local/lib/docker/cli-plugins
DockerChoice=auto
RELAY=""
WANT_DASHBOARD=1
UNINSTALL=0
PYTHON="$(command -v python3 2>/dev/null || true)"

say() { printf '%s\n' "$*"; }
warn() { printf '警告: %s\n' "$*" >&2; }
die() { printf '錯誤: %s\n' "$*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }

usage() {
	# the comment block at the top of this file
	sed -n '2,/^set -euo pipefail/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
}

# ---------------------------------------------------------------- arguments

ARGS=("$@")
while [ $# -gt 0 ]; do
	case "$1" in
	--dir) DIR="${2:?--dir needs a path}"; shift 2 ;;
	--relay) RELAY="${2:?--relay needs host[:port]}"; shift 2 ;;
	--docker) DockerChoice="${2:?--docker needs auto, bundled or system}"; shift 2 ;;
	--no-dashboard) WANT_DASHBOARD=0; shift ;;
	--uninstall) UNINSTALL=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; die "unknown option: $1 (options are --dir --relay --docker --no-dashboard --uninstall)" ;;
	esac
done
case "$DockerChoice" in auto | bundled | system) ;; *) die "--docker takes auto, bundled or system" ;; esac

if [ "$(id -u)" -ne 0 ]; then
	command -v sudo >/dev/null 2>&1 || die "run this as root"
	# the same options again as root
	exec sudo -- "$BASH" "$BUNDLE/install.sh" ${ARGS[@]+"${ARGS[@]}"}
fi

[ "$(uname -s)" = Linux ] || die "this installs on Linux"
[ -d /run/systemd/system ] || die "systemd is needed (the engine, the dashboard and the report run as systemd units)"
# ARCH can be set to force a bundle architecture (amd64 or arm64) instead of the machine's.
case "${ARCH:-$(uname -m)}" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "unsupported machine: $(uname -m) (x86_64 or aarch64)" ;;
esac

# ---------------------------------------------------------------- uninstall

if [ "$UNINSTALL" = 1 ]; then
	step "Stopping and removing RustDesk Mega"
	if [ -x /usr/local/bin/rd ]; then RD=/usr/local/bin/rd; else RD="docker"; fi
	systemctl disable --now rustdesk-export.timer rustdesk-kenny.service 2>/dev/null || true
	if [ -f "$DIR/docker-compose.yml" ] && "$RD" compose version >/dev/null 2>&1; then
		(cd "$DIR" && "$RD" compose down --remove-orphans) || warn "could not stop the containers"
	fi
	for u in rustdesk-kenny.service rustdesk-export.service rustdesk-export.timer; do
		rm -f "$UNIT_DIR/$u"
	done
	if [ -f "$ENGINE_UNIT" ]; then
		systemctl disable --now rustdesk-engine.service 2>/dev/null || true
		rm -f "$ENGINE_UNIT"
	fi
	rm -f /usr/local/bin/rd "$CLI_PLUGINS/docker-compose"
	systemctl daemon-reload
	say "Removed: containers, systemd units, the rd command and the compose plugin."
	say "Kept: $DIR (key, database, reports) and $RUNTIME (the engine's files)."
	say "Delete those two directories to remove everything."
	exit 0
fi

# ---------------------------------------------------------------- checks

step "Checking this machine ($ARCH, version $VERSION)"
[ -f "$BUNDLE/images/rustdesk-server-mega-$VERSION-$ARCH.tar" ] || die "the bundle has no image for $ARCH"
if command -v sha256sum >/dev/null 2>&1 && [ -f "$BUNDLE/SHA256SUMS" ]; then
	(cd "$BUNDLE" && sha256sum --quiet -c SHA256SUMS) || die "the bundle is damaged: a file does not match SHA256SUMS"
	say "bundle checksums ok"
else
	warn "sha256sum is missing: the bundle's files were not verified"
fi
if [ -z "$RELAY" ]; then
	RELAY="$("$PYTHON" - <<'PYEOF' 2>/dev/null || true
import socket, subprocess


def ipv4(text):
	for word in text.split():
		try:
			socket.inet_pton(socket.AF_INET, word)
		except OSError:
			continue
		if not word.startswith("127."):
			return word
	return ""


def main():
	try:
		out = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], stdout=subprocess.PIPE,
		                     universal_newlines=True, timeout=5).stdout.split()
		if "src" in out:
			print(out[out.index("src") + 1])
			return
	except (OSError, ValueError, subprocess.SubprocessError):
		pass
	try:
		out = subprocess.run(["hostname", "-I"], stdout=subprocess.PIPE, universal_newlines=True,
		                     timeout=5).stdout
		ip = ipv4(out)
		if ip:
			print(ip)
			return
	except (OSError, subprocess.SubprocessError):
		pass
	try:
		out = subprocess.run(["hostname", "-i"], stdout=subprocess.PIPE, universal_newlines=True,
		                     timeout=5).stdout
		print(ipv4(out))
	except (OSError, subprocess.SubprocessError):
		print("")


main()
PYEOF
)"
fi
[ -n "$RELAY" ] || die "could not find this server's address: pass --relay host[:port] (the address the clients reach it on)"
case "$RELAY" in
*:*) ;;
*) RELAY="$RELAY:21117" ;;
esac
say "relay address handed to the clients: $RELAY"

if [ -f "$DIR/docker-compose.yml" ]; then
	say "an installation exists in $DIR: it is upgraded in place (key, database and settings are kept)"
fi

# ---------------------------------------------------------------- the engine

# $1: an option more, as $'\n\t--option \\': a line of its own in the unit file ('' for none).
write_engine_unit() {
	cat >"$ENGINE_UNIT" <<EOF
[Unit]
Description=Docker engine for RustDesk Mega (dedicated; $ENGINE_SOCK)
After=network-online.target
Wants=network-online.target

[Service]
# runc, containerd and docker-init live next to dockerd, outside the usual PATH.
Environment=PATH=$RUNTIME/docker:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# Host networking only: no bridge, no NAT, so the host's firewall and forwarding are untouched.
ExecStart=$RUNTIME/docker/dockerd \\
	--host=$ENGINE_SOCK \\
	--data-root=$RUNTIME/data \\
	--exec-root=$RUNTIME/exec \\
	--pidfile=$RUNTIME/docker.pid \\
	--userland-proxy-path=$RUNTIME/docker/docker-proxy \\$1
	--group=root \\
	--bridge=none \\
	--iptables=false \\
	--ip6tables=false \\
	--ip-forward=false \\
	--log-level=warn
Restart=always
RestartSec=5
LimitNOFILE=infinity
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
TimeoutStartSec=0
Delegate=yes
KillMode=process

[Install]
WantedBy=multi-user.target
EOF
}

wait_for_engine() {
	for _ in $(seq 1 60); do
		rd info >/dev/null 2>&1 && return 0
		sleep 1
	done
	die "the Docker engine did not come up: systemctl status rustdesk-engine, journalctl -u rustdesk-engine"
}

use_bundled=0
system_docker_ok() {
	command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1
}
if [ "$DockerChoice" = bundled ]; then
	use_bundled=1
elif [ -x "$RUNTIME/docker/dockerd" ]; then
	use_bundled=1
	say "the dedicated engine in $RUNTIME already exists: it is kept"
elif system_docker_ok; then
	say "Docker is running on this host: it is used (--docker bundled would install the dedicated engine)"
else
	use_bundled=1
fi

if [ "$use_bundled" = 1 ]; then
	step "Installing the dedicated Docker engine"
	command -v tar >/dev/null 2>&1 || die "tar is missing"
	tgz="$(ls "$BUNDLE/docker/$ARCH/"docker-*.tgz 2>/dev/null | head -n 1)"
	[ -n "$tgz" ] || die "the bundle has no Docker for $ARCH"
	mkdir -p "$RUNTIME/data" "$RUNTIME/exec"
	tar xzf "$tgz" -C "$RUNTIME"
	chmod a+x "$RUNTIME"/docker/*
	# an engine that had to use vfs last time keeps it
	storage=""
	if grep -q -- '--storage-driver=vfs' "$ENGINE_UNIT" 2>/dev/null; then
		storage=$'\n\t--storage-driver=vfs \\'
	fi
	write_engine_unit "$storage"
	cat >/usr/local/bin/rd <<EOF
#!/bin/sh
# Docker for RustDesk Mega: the dedicated engine, with the compose plugin next to it.
exec $RUNTIME/docker/docker -H $ENGINE_SOCK "\$@"
EOF
else
	step "Using the host's Docker"
	cat >/usr/local/bin/rd <<'EOF'
#!/bin/sh
# Docker for RustDesk Mega: the host's own Docker.
exec docker "$@"
EOF
fi
chmod a+x /usr/local/bin/rd
if [ "$ARCH" = amd64 ]; then carch=x86_64; else carch=aarch64; fi
mkdir -p "$CLI_PLUGINS"
cp "$BUNDLE/docker/$ARCH/docker-compose" "$CLI_PLUGINS/docker-compose"
chmod a+x "$CLI_PLUGINS/docker-compose"
systemctl daemon-reload
if [ "$use_bundled" = 1 ]; then
	# restart, not start: an engine that was already running gets the new binaries
	systemctl enable rustdesk-engine.service
	systemctl restart rustdesk-engine.service
fi
wait_for_engine
rd compose version >/dev/null 2>&1 || die "the compose plugin does not run: rd compose version"
say "Docker $(rd info --format '{{.ServerVersion}}') and $(rd compose version --short) are ready"

# ---------------------------------------------------------------- the server

step "Starting hbbs and hbbr in $DIR"
IMAGE_FILE="rustdesk-server-mega-$VERSION-$ARCH"
IMAGE="rustdesk-server-mega:$VERSION-$ARCH"   # the tag, once loaded
rd load -qi "$BUNDLE/images/$IMAGE_FILE.tar"
if [ "$use_bundled" = 1 ]; then
	# A root filesystem that is overlayfs itself (a container, some VPS) cannot carry another
	# overlayfs on top. vfs is slower and uses more disk, but works everywhere.
	if ! rd run --rm --pull never --network none "$IMAGE" rustdesk-utils genkeypair >/dev/null 2>&1; then
		say "overlay storage does not work on this filesystem: the engine uses the vfs storage driver"
		write_engine_unit $'\n\t--storage-driver=vfs \\'
		systemctl daemon-reload
		systemctl restart rustdesk-engine.service
		wait_for_engine
		rd load -qi "$BUNDLE/images/$IMAGE_FILE.tar"   # the storage driver changed: so did the image store
		rd run --rm --pull never --network none "$IMAGE" rustdesk-utils genkeypair >/dev/null 2>&1 \
			|| die "the engine cannot run containers: journalctl -u rustdesk-engine"
	fi
fi
mkdir -p "$DIR/data"
if [ ! -s "$DIR/data/machine-id" ]; then
	# The servers read /etc/machine-id at start; without one they log two errors.
	(umask 077 && printf '%s\n' "$("$PYTHON" -c 'import secrets; print(secrets.token_hex(16))' 2>/dev/null || head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$DIR/data/machine-id")
fi
for name in "$NAME_HBBS" "$NAME_HBBR"; do
	# a container of that name that this project does not own is in the way
	if [ "$(rd inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$name" 2>/dev/null || true)" != "$PROJECT" ]; then
		rd rm -f "$name" >/dev/null 2>&1 || true
	fi
done

tz_mount=""
[ -f /etc/localtime ] && tz_mount=$'\n    - /etc/localtime:/etc/localtime:ro'
cat >"$DIR/.env" <<EOF
# RustDesk Mega $VERSION. After a change: rd compose up -d
TAG=$VERSION
ARCH=$ARCH
RELAY=$RELAY
EOF
cat >"$DIR/docker-compose.yml" <<EOF
# RustDesk Mega, written by install.sh. Settings are in .env; after changing them: rd compose up -d
name: $PROJECT

x-server: &server
  image: rustdesk-server-mega:\${TAG:?}-\${ARCH:?}
  network_mode: host
  volumes:
    - ./data:/data
    - ./data/machine-id:/etc/machine-id:ro$tz_mount
  environment:
    RUST_LOG: info
    TCP_ONLY: "Y"          # no UDP at all; clients need disable-udp=Y
    ALWAYS_USE_RELAY: "Y"  # every session goes through hbbr
  logging:
    driver: json-file
    options:
      max-size: 20m
      max-file: "5"
  restart: unless-stopped

services:
  hbbr:
    <<: *server
    command: ["hbbr", "-k", "_"]
    # 21117 relay, 21119 websocket relay (for the browser client)

  hbbs:
    <<: *server
    # -r: the relay address handed to the clients
    command: ["hbbs", "-r", "\${RELAY:?set RELAY in .env}", "-k", "_"]
    depends_on:
      - hbbr
    # 21115 NAT type test and console (console from this host only), 21116 registration,
    # 21118 websocket rendezvous (for the browser client)
EOF
(cd "$DIR" && rd compose up -d --pull never --remove-orphans)
for _ in $(seq 1 30); do
	if (exec 3<>"/dev/tcp/127.0.0.1/21115") 2>/dev/null; then break; fi
	sleep 1
done
(cd "$DIR" && rd compose ps --format 'table {{.Name}}\t{{.Status}}')

console() { (exec 3<>"/dev/tcp/127.0.0.1/$1" && printf '%s' "$2" >&3 && timeout 3 cat <&3) 2>/dev/null || true; }
status="$(console 21115 status)"
if printf '%s\n' "$status" | grep -q '^edition=mega$' && printf '%s\n' "$status" | grep -q '^udp_enabled=0$'; then
	say "hbbs is up: Mega edition, TCP only"
else
	warn "hbbs does not answer its console as expected: rd compose logs hbbs"
fi
udp="$(awk 'NR > 1 && $2 ~ /:52C4$/ {n++} END {print n + 0}' /proc/net/udp /proc/net/udp6 2>/dev/null || echo 0)"
if [ "$udp" = 0 ]; then say "nothing listens on UDP 21116 (correct)"; else warn "something listens on UDP port 21116: not TCP only"; fi

# ---------------------------------------------------------------- kenny

if [ -z "$PYTHON" ]; then
	warn "python3 is missing: the dashboard and the daily report are not installed (apt install python3, then run this again)"
	WANT_DASHBOARD=0
fi
if [ "$WANT_DASHBOARD" = 1 ]; then
	step "Installing the dashboard and the daily report"
	mkdir -p "$DIR/kenny"
	cp "$BUNDLE"/kenny/*.py "$DIR/kenny/"
	rm -rf "$DIR/vendor"
	cp -R "$BUNDLE/vendor" "$DIR/vendor"   # Flask, for a host that has none
	if [ -f "$DIR/kenny/config.ini" ]; then
		say "kenny/config.ini exists and is kept"
	else
		if [ "$use_bundled" = 1 ]; then docker_cmd="$RUNTIME/docker/docker"; docker_host="$ENGINE_SOCK"; else docker_cmd="docker"; docker_host=""; fi
		cat >"$DIR/kenny/config.ini" <<EOF
# kenny settings, written by install.sh. Everything else keeps the default (rdconfig.py).
[paths]
base = $DIR

[logs]
backend = docker
docker = $docker_cmd
docker_host = $docker_host
hbbs_container = $NAME_HBBS
hbbr_container = $NAME_HBBR

[server]
hbbs_console = 127.0.0.1:21115
hbbr_console = 127.0.0.1:21117
ports = 21115, 21116, 21117, 21118, 21119
rendezvous_port = 21116
public_host = ${RELAY%:*}

[web]
# Reachable from this host only until a password is set:
#   python3 $DIR/kenny/rdweb.py --hash-password
# then host = 0.0.0.0 and: systemctl restart rustdesk-kenny
host = 127.0.0.1
port = 21120
EOF
	fi
	pythonpath=""
	if ! "$PYTHON" -c 'import flask' >/dev/null 2>&1; then
		if PYTHONPATH="$DIR/vendor" "$PYTHON" -c 'import flask' >/dev/null 2>&1; then
			pythonpath="Environment=PYTHONPATH=$DIR/vendor"
			say "Flask is not installed: the copy in the bundle is used"
		else
			warn "Flask is missing and the bundled copy does not load with this Python: the dashboard is not installed"
			WANT_DASHBOARD=0
		fi
	fi
fi
if [ "$WANT_DASHBOARD" = 1 ]; then
	after="After=network-online.target"
	[ -f "$ENGINE_UNIT" ] && after="$after rustdesk-engine.service"
	cat >"$UNIT_DIR/rustdesk-kenny.service" <<EOF
[Unit]
Description=RustDesk Mega dashboard (kenny)
$after
Documentation=file://$DIR/kenny/README.md

[Service]
Environment=RDWEB_CONFIG=$DIR/kenny/config.ini
$pythonpath
WorkingDirectory=$DIR/kenny
ExecStart=$PYTHON $DIR/kenny/rdweb.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
	cat >"$UNIT_DIR/rustdesk-export.service" <<EOF
[Unit]
Description=RustDesk Mega daily report (kenny/export_logs.py)
After=rustdesk-kenny.service

[Service]
Type=oneshot
Environment=RDWEB_CONFIG=$DIR/kenny/config.ini
WorkingDirectory=$DIR/kenny
ExecStart=$PYTHON $DIR/kenny/export_logs.py
TimeoutStartSec=900
EOF
	cat >"$UNIT_DIR/rustdesk-export.timer" <<EOF
[Unit]
Description=Write yesterday's RustDesk Mega report

[Timer]
OnCalendar=*-*-* 00:05:00
Persistent=true
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
EOF
	systemctl daemon-reload
	systemctl enable --now rustdesk-kenny.service rustdesk-export.timer
	up=0
	for _ in $(seq 1 20); do
		if (exec 3<>"/dev/tcp/127.0.0.1/21120") 2>/dev/null; then up=1; break; fi
		sleep 0.5
	done
	if [ "$up" = 1 ]; then
		say "the dashboard listens on http://127.0.0.1:21120 (from this host)"
	else
		warn "the dashboard did not start: journalctl -u rustdesk-kenny"
	fi
	# Not needed for today's data, but it shows at once whether the report can be written.
	if (cd "$DIR/kenny" && systemctl start rustdesk-export.service); then
		say "the report works: $DIR/reports/ (a folder per day in reports/daily/, written after 00:05)"
	else
		warn "the report failed: journalctl -u rustdesk-export"
	fi
fi

# ---------------------------------------------------------------- summary

step "Done"
key="$(cat "$DIR/data/id_ed25519.pub" 2>/dev/null || true)"
say "Server:      RustDesk Mega $VERSION, TCP only, every session relayed"
say "ID server:   ${RELAY%:*}   ports 21115 21116 21117 (TCP; open them in the firewall)"
say "Relay:       $RELAY"
say "Key:         ${key:-not written yet: cat $DIR/data/id_ed25519.pub}"
say "Clients:     ID server ${RELAY%:*}, relay $RELAY, Key as above, and in the advanced settings:"
say "             disable-udp=Y   (required: the server has no UDP)   allow-always-relay=Y"
say "Management:  cd $DIR && rd compose ps | logs -f | down | up -d      (settings: .env)"
if [ "$WANT_DASHBOARD" = 1 ]; then
	say "Dashboard:   http://127.0.0.1:21120 from this host (ssh -L 21120:127.0.0.1:21120, or set a password in $DIR/kenny/config.ini)"
	say "Reports:     $DIR/reports/, one folder per day in reports/daily/"
fi
