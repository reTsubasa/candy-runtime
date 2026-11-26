#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
health=$root/linux/server/apps/candy-server/candy-server-health-check
tmp=$(mktemp -d "${TMPDIR:-/tmp}/candy-server-health-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
bin=$tmp/bin
config=$tmp/server.toml
mkdir -p "$bin"
printf '%s\n' 'listen = "0.0.0.0:8443"' > "$config"

cat > "$bin/systemctl" <<'EOF'
#!/bin/sh
[ "${FAKE_SERVICE_ACTIVE:-0}" = 1 ]
EOF
cat > "$bin/ss" <<'EOF'
#!/bin/sh
[ "$1" = -H ] && [ "$3" = 'sport = :8443' ] || exit 2
printf '%s\n' "$2" >> "$FAKE_SS_CALLS"
case "$2" in
	-lun) [ "${FAKE_UDP_LISTENER:-0}" = 1 ] && printf '%s\n' 'UNCONN 0 0 0.0.0.0:8443 0.0.0.0:*' ;;
	-ltn) [ "${FAKE_TCP_LISTENER:-0}" = 1 ] && printf '%s\n' 'LISTEN 0 128 [::]:8443 [::]:*' ;;
	*) exit 2 ;;
esac
exit 0
EOF
chmod 0755 "$bin/systemctl" "$bin/ss"

export PATH="$bin:$PATH"
export CANDY_SYSTEMCTL="$bin/systemctl"
export CANDY_SERVER_CONFIG="$config"
export CANDY_SERVER_HEALTH_WAIT_SECONDS=0
export FAKE_SERVICE_ACTIVE=1
export FAKE_SS_CALLS="$tmp/ss.calls"

expect_failure() {
	expected=$1
	shift
	if env "$@" "$health" > "$tmp/health.out" 2>&1; then
		printf '%s\n' "health check incorrectly passed (expected: $expected)" >&2
		exit 1
	fi
	grep -F "$expected" "$tmp/health.out" >/dev/null || {
		cat "$tmp/health.out" >&2
		exit 1
	}
}

FAKE_UDP_LISTENER=1 "$health"
expect_failure 'UDP port 8443' FAKE_TCP_LISTENER=1
expect_failure 'did not become active' FAKE_SERVICE_ACTIVE=0 FAKE_UDP_LISTENER=1

printf '%s\n' 'listen = "0.0.0.0:8443"' '[transport]' 'carrier = "quic"' > "$config"
FAKE_UDP_LISTENER=1 "$health"
expect_failure 'UDP port 8443' FAKE_TCP_LISTENER=1

printf '%s\n' 'listen = "0.0.0.0:8443"' '[transport]' 'carrier = "udp"' > "$config"
FAKE_UDP_LISTENER=1 "$health"
expect_failure 'UDP port 8443' FAKE_TCP_LISTENER=1

cat > "$config" <<'EOF'
listen = "[::]:8443"
[transport] # Carrier for the public listener
carrier = 'tcp' # A literal TOML string
[qos]
server_udp_multiplier = 1
EOF
: > "$FAKE_SS_CALLS"
FAKE_TCP_LISTENER=1 "$health"
[ "$(cat "$FAKE_SS_CALLS")" = '-ltn' ]
expect_failure 'TCP port 8443' FAKE_UDP_LISTENER=1

printf '%s\n' 'listen = "0.0.0.0:8443"' '[transport]' 'carrier = "auto"' > "$config"
FAKE_TCP_LISTENER=1 FAKE_UDP_LISTENER=1 "$health"
expect_failure 'UDP port 8443 and TCP port 8443' FAKE_UDP_LISTENER=1
expect_failure 'UDP port 8443 and TCP port 8443' FAKE_TCP_LISTENER=1

printf '%s\n' 'listen = "0.0.0.0:8443"' '[transport]' 'carrier = "unknown"' > "$config"
expect_failure 'carrier must be udp or tcp' FAKE_TCP_LISTENER=1 FAKE_UDP_LISTENER=1

printf '%s\n' 'listen = "0.0.0.0:8443"' '[transport]' 'carrier = tcp' > "$config"
expect_failure 'invalid [transport] carrier' FAKE_TCP_LISTENER=1 FAKE_UDP_LISTENER=1

printf '%s\n' 'listen = "0.0.0.0:8443"' '[transport]' '# carrier = "tcp"' '[unrelated]' 'carrier = "tcp"' > "$config"
FAKE_UDP_LISTENER=1 "$health"
expect_failure 'UDP port 8443' FAKE_TCP_LISTENER=1

printf '%s\n' 'listen = "0.0.0.0:not-a-port"' > "$config"
expect_failure 'server listen port is invalid'

printf '%s\n' "Candy Linux server listener health check test passed"
