#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
installer=$root/linux/server/packaging/install-candy-server.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/candy-server-endpoint-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
fail() { printf '%s\n' "install_candy_server_endpoint_test: $*" >&2; exit 1; }

mkdir -p "$tmp/bin"
cat >"$tmp/bin/id" <<'EOF'
#!/bin/sh
case "${1:-}" in -u) printf '%s\n' 0 ;; *) exit 1 ;; esac
EOF
cat >"$tmp/bin/systemctl" <<'EOF'
#!/bin/sh
exit 0
EOF
cat >"$tmp/bin/openssl" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 0755 "$tmp/bin"/*

PATH="$tmp/bin:$PATH" sh "$installer" --dry-run --public-endpoint 203.0.113.10:18443 >"$tmp/ipv4.out"
grep -F 'public-endpoint: 203.0.113.10:18443' "$tmp/ipv4.out" >/dev/null ||
	fail "valid IPv4 endpoint was not retained"
PATH="$tmp/bin:$PATH" sh "$installer" --dry-run --public-endpoint '[2001:db8::10]:18443' >"$tmp/ipv6.out"
grep -F 'public-endpoint: [2001:db8::10]:18443' "$tmp/ipv6.out" >/dev/null ||
	fail "valid IPv6 endpoint was not retained"

for endpoint in server.example.test:18443 0.0.0.0:18443 203.0.113.999:18443 203.0.113.10:0 2001:db8::10:18443; do
	if PATH="$tmp/bin:$PATH" sh "$installer" --dry-run --public-endpoint "$endpoint" >"$tmp/invalid.out" 2>&1; then
		fail "invalid public endpoint was accepted: $endpoint"
	fi
done

grep -F '[ -n "$PUBLIC_ENDPOINT" ] || return 0' "$installer" >/dev/null ||
	fail "an upgrade without an endpoint would not preserve the existing value"
grep -F 'run cp "$cloud_sync_env_backup" "$CLOUD_SYNC_ENV"' "$installer" >/dev/null ||
	fail "installer rollback does not restore the previous endpoint"
grep -F 'run chmod 0640 "$CLOUD_SYNC_ENV"' "$installer" >/dev/null ||
	fail "restored endpoint permissions are not protected"
grep -F 'LimitMEMLOCK=64M' "$installer" >/dev/null ||
	fail "generated server unit has no transaction agent memlock limit"
grep -F 'SYSCTL_POLICY=/usr/lib/sysctl.d/60-candy-server.conf' "$installer" >/dev/null ||
	fail "installer has no persistent QUIC sysctl policy"
grep -F 'UDP_BUFFER_MAX_BYTES=16777216' "$installer" >/dev/null ||
	fail "installer has the wrong QUIC socket maximum"
grep -F 'target_rmem_max=$previous_rmem_max' "$installer" >/dev/null ||
	fail "installer does not preserve a higher receive buffer maximum"
grep -F 'target_wmem_max=$previous_wmem_max' "$installer" >/dev/null ||
	fail "installer does not preserve a higher send buffer maximum"
grep -F 'net.core.rmem_max = $target_rmem_max' "$installer" >/dev/null ||
	fail "installer does not persist the effective receive buffer maximum"
grep -F 'net.core.wmem_max = $target_wmem_max' "$installer" >/dev/null ||
	fail "installer does not persist the effective send buffer maximum"
if grep -F 'AmbientCapabilities=' "$installer" >/dev/null; then
	fail "installer grants ambient capabilities for kernel tuning"
fi

host=$tmp/host
bundle=$tmp/bundle
mkdir -p "$host/etc/candy" "$host/var/lib/candy/tls" "$host/opt/candy" "$bundle/install" "$bundle/usr/local/libexec"
sed -e "s|^INSTALL_PREFIX=.*|INSTALL_PREFIX=$host/opt/candy|" \
	-e "s|^CONFIG_DIR=.*|CONFIG_DIR=$host/etc/candy|" \
	-e "s|^STATE_DIR=.*|STATE_DIR=$host/var/lib/candy|" \
	-e "s|^BACKUP_DIR=.*|BACKUP_DIR=$host/var/backups/candy|" \
	-e "s|^SERVICE_PATH=.*|SERVICE_PATH=$host/etc/candy/candy-server.service|" \
	-e "s|^LEGACY_ROOT=.*|LEGACY_ROOT=$host/legacy|" \
	-e "s|^SYSCTL_POLICY=.*|SYSCTL_POLICY=$host/usr/lib/sysctl.d/60-candy-server.conf|" \
	-e 's|^cert_file=.*|cert_file=$tls_dir/server.crt|' \
	-e 's|^key_file=.*|key_file=$tls_dir/server.key|' \
	"$installer" > "$bundle/install/install-candy-server.sh"
cp "$root/linux/server/apps/candy-server/candy-server-health-check" "$bundle/usr/local/libexec/"
chmod 0755 "$bundle/usr/local/libexec/candy-server-health-check"
printf '%s\n' 'fake cert' > "$host/var/lib/candy/tls/server.crt"
printf '%s\n' 'fake key' > "$host/var/lib/candy/tls/server.key"
truncate -s 52428800 "$host/var/lib/candy/congestion-test.bin"
config=$host/etc/candy/server.toml

cat > "$tmp/bin/systemctl" <<'EOF'
#!/bin/sh
set -eu
printf 'systemctl %s\n' "$*" >> "$FAKE_INSTALL_LOG"
case "$1" in
	is-active) [ -f "$FAKE_ACTIVE" ] ;;
	enable|start) touch "$FAKE_ACTIVE" ;;
	stop) rm -f "$FAKE_ACTIVE" ;;
	show) printf '%s\n' "${FAKE_RESTARTS:-0}" ;;
	daemon-reload|disable) : ;;
	*) exit 2 ;;
esac
EOF
cat > "$tmp/bin/ss" <<'EOF'
#!/bin/sh
set -eu
[ "$CANDY_SERVER_CONFIG" = "$FAKE_CONFIG" ] && [ "$CANDY_SERVER_SERVICE" = candy-server ]
[ "$1" = -H ] && [ "$3" = 'sport = :38443' ]
printf 'ss %s\n' "$2" >> "$FAKE_INSTALL_LOG"
case "$2" in
	-lun) [ "${FAKE_UDP_LISTENER:-0}" = 1 ] && printf 'UNCONN 0 0 0.0.0.0:38443 0.0.0.0:*\n' ;;
	-ltn) [ "${FAKE_TCP_LISTENER:-0}" = 1 ] && printf 'LISTEN 0 128 0.0.0.0:38443 0.0.0.0:*\n' ;;
	*) exit 2 ;;
esac
exit 0
EOF
cat > "$tmp/bin/date" <<'EOF'
#!/bin/sh
printf '%s\n' "$FAKE_RELEASE"
EOF
cat > "$tmp/bin/core" <<'EOF'
#!/bin/sh
[ "$*" = runtime-api-version ] && printf '%s\n' 1
EOF
cat > "$tmp/bin/artifact" <<'EOF'
#!/bin/sh
set -eu
[ "$1" = --config ] && [ "$2" = "$FAKE_CONFIG" ]
case "$3" in
	--check-config) : ;;
	--preflight) printf '%s\n' '{"cert_sha256":"fake-cert-sha256"}' ;;
	*) exit 2 ;;
esac
EOF
for command in chown journalctl; do printf '%s\n' '#!/bin/sh' 'exit 0' > "$tmp/bin/$command"; done
printf '%s\n' '#!/bin/sh' 'case "$1" in -n) printf "16777216\n" ;; -w) : ;; *) exit 2 ;; esac' > "$tmp/bin/sysctl"
printf '%s\n' '#!/bin/sh' 'printf "0\n"' > "$tmp/bin/id"
chmod 0755 "$tmp/bin"/*
export PATH="$tmp/bin:$PATH"
export FAKE_ACTIVE=$tmp/service-active FAKE_INSTALL_LOG=$tmp/install.log FAKE_CONFIG=$config
export CANDY_SERVER_HEALTH_WAIT_SECONDS=0 CANDY_SYSCTL=$tmp/bin/sysctl
unset CANDY_SERVER_HEALTH_CHECK CANDY_SYSTEMCTL

install_fixture() {
	sh "$bundle/install/install-candy-server.sh" --core-binary "$tmp/bin/core" \
		--artifact-file "$tmp/bin/artifact" --public-host 203.0.113.10
}

printf '%s\n' 'listen = "0.0.0.0:38443"' '[transport]' 'carrier = "tcp"' > "$config"
FAKE_RELEASE=tcp FAKE_TCP_LISTENER=1 install_fixture > "$tmp/tcp.out"
grep -Fx 'ss -ltn' "$FAKE_INSTALL_LOG" >/dev/null || fail "TCP installation skipped the TCP listener check"
if grep -Fx 'ss -lun' "$FAKE_INSTALL_LOG" >/dev/null; then
	fail "TCP-only installation required a UDP listener"
fi

printf '%s\n' 'listen = "0.0.0.0:38443"' '[transport]' 'carrier = "auto"' > "$config"
: > "$FAKE_INSTALL_LOG"
FAKE_RELEASE=dual FAKE_TCP_LISTENER=1 FAKE_UDP_LISTENER=1 install_fixture > "$tmp/dual.out"
grep -Fx 'ss -lun' "$FAKE_INSTALL_LOG" >/dev/null || fail "dual installation skipped the UDP listener check"
grep -Fx 'ss -ltn' "$FAKE_INSTALL_LOG" >/dev/null || fail "dual installation skipped the TCP listener check"

if FAKE_RELEASE=incomplete FAKE_UDP_LISTENER=1 install_fixture > "$tmp/incomplete.out" 2>&1; then
	fail "dual installation accepted a missing TCP listener"
fi
grep -F 'listener health check failed; previous service state restored' "$tmp/incomplete.out" >/dev/null ||
	fail "failed listener health check did not roll back"
[ "$(readlink "$host/opt/candy/current")" = "$host/opt/candy/releases/dual" ] || fail "rollback did not restore the prior launcher"
[ -f "$FAKE_ACTIVE" ] || fail "rollback did not restart the previous service"

if FAKE_RELEASE=restarted FAKE_RESTARTS=1 FAKE_TCP_LISTENER=1 FAKE_UDP_LISTENER=1 install_fixture > "$tmp/restarted.out" 2>&1; then
	fail "installer accepted a restarted service"
fi
grep -F 'restarted during verification: NRestarts=1; previous service state restored' "$tmp/restarted.out" >/dev/null ||
	fail "service restart did not trigger rollback"

printf '%s\n' "Candy Linux server public endpoint installer test passed"
