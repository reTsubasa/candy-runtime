#!/bin/sh
set -eu

# Non-production integration harness for the OpenWrt H2 runtime path.
#
# It sources the real candy.init, generates a real runtime profile with the
# real generate_config(), starts the real H2 client supervisor through
# run_client(), and drives a real Core reload through reload_runtime_locked().
# Only OpenWrt-only or host-mutating surfaces are mocked: UCI, jsonfilter,
# firewall/DNS/status application, and detached fail-open dispatch.

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
core_bin=${CANDY_H2_CORE_BIN:-/target/debug/candy-core}
required=${CANDY_RUNTIME_H2_REAL_CORE_REQUIRED:-0}
core_volume=${CANDY_H2_CORE_VOLUME:-candy-core-native-target}
core_image=${CANDY_H2_CORE_IMAGE:-candy-core-session:verify}

fail() {
	printf '%s\n' "h2_real_core_integration_test: $*" >&2
	exit 1
}

skip() {
	if [ "$required" = 1 ]; then
		fail "$*"
	fi
	printf '%s\n' "H2 real Core integration skipped: $*"
	exit 0
}

case "$required" in
	0|1) ;;
	*) fail "CANDY_RUNTIME_H2_REAL_CORE_REQUIRED must be 0 or 1" ;;
esac

# Host-side convenience: if this script is launched on a machine without the
# mounted debug Core, run the same script inside the verification image.
if [ ! -x "$core_bin" ] && [ "${CANDY_H2_INSIDE_CONTAINER:-0}" != 1 ]; then
	command -v docker >/dev/null 2>&1 || skip "Docker is unavailable"
	docker info >/dev/null 2>&1 || skip "Docker daemon is unavailable"
	docker volume inspect "$core_volume" >/dev/null 2>&1 ||
		skip "Docker volume $core_volume is unavailable"
	docker image inspect "$core_image" >/dev/null 2>&1 ||
		skip "Docker image $core_image is unavailable"
	exec docker run --rm --name "candy-h2-runtime-e2e-$$" \
		--mount "type=bind,src=$repo_root,dst=/work,readonly" \
		--mount "type=volume,src=$core_volume,dst=/target,readonly" \
		--env CANDY_H2_INSIDE_CONTAINER=1 \
		--env CANDY_RUNTIME_H2_REAL_CORE_REQUIRED="$required" \
		--workdir /work \
		"$core_image" \
		sh /work/scripts/h2_real_core_integration_test.sh
fi

[ -x "$core_bin" ] || skip "real Core executable is unavailable: $core_bin"
[ "$("$core_bin" runtime-api-version 2>/dev/null || true)" = 1 ] ||
	skip "real Core does not expose Process API v1"
command -v jq >/dev/null 2>&1 || fail "jq is required"
command -v openssl >/dev/null 2>&1 || fail "openssl is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/candy-h2-real-core.XXXXXX")
run_client_pid=
server_pid=
backend_pid=

cleanup() {
	set +e
	if [ -n "$run_client_pid" ]; then
		kill -TERM "$run_client_pid" 2>/dev/null || true
		wait "$run_client_pid" 2>/dev/null || true
		kill -KILL "$run_client_pid" 2>/dev/null || true
	fi
	if [ -n "$backend_pid" ]; then
		kill -TERM "$backend_pid" 2>/dev/null || true
		wait "$backend_pid" 2>/dev/null || true
	fi
	if [ -n "$server_pid" ]; then
		kill -TERM "$server_pid" 2>/dev/null || true
		wait "$server_pid" 2>/dev/null || true
	fi
	rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

dump_diagnostics() {
	printf '%s\n' "--- runtime log ---" >&2
	tail -n 120 "$tmp/candy.log" 2>/dev/null >&2 || true
	printf '%s\n' "--- client process log ---" >&2
	tail -n 120 "$tmp/client.log" 2>/dev/null >&2 || true
	printf '%s\n' "--- server log ---" >&2
	tail -n 120 "$tmp/server.log" 2>/dev/null >&2 || true
	printf '%s\n' "--- backend log ---" >&2
	tail -n 40 "$tmp/backend.log" 2>/dev/null >&2 || true
	printf '%s\n' "--- passive status ---" >&2
	cat "$tmp/runtime/passive-status.json" 2>/dev/null >&2 || true
	printf '\n'
}

diagnose_and_fail() {
	dump_diagnostics
	fail "$*"
}

mkdir -p "$tmp/bin" "$tmp/runtime" "$tmp/server" "$tmp/rulesets/etc" \
	"$tmp/rulesets/share" "$tmp/rulesets/runtime" "$tmp/fw" "$tmp/uci"

# ---------------------------------------------------------------------------
# Ephemeral credentials and loopback-avoiding addresses
# ---------------------------------------------------------------------------

secret=$(openssl rand -hex 24)
wrong_secret=$(openssl rand -hex 24)
[ "$wrong_secret" != "$secret" ] || fail "ephemeral secrets collided"

openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
	-keyout "$tmp/server/key.pem" -out "$tmp/server/cert.pem" \
	-subj "/CN=candy-h2.test" \
	-addext "subjectAltName=DNS:candy-h2.test" >/dev/null 2>&1 ||
	fail "could not generate ephemeral H2 server certificate"
cert_pin=$(openssl x509 -in "$tmp/server/cert.pem" -outform DER |
	openssl dgst -sha256 -r | awk '{print $1}')
case "$cert_pin" in
	????????????????????????????????????????????????????????????????) ;;
	*) fail "could not derive the ephemeral certificate pin" ;;
esac

server_ip=$(hostname -i 2>/dev/null | awk '
	{
		for (i = 1; i <= NF; i++) {
			count = split($i, octet, ".")
			first = octet[1] + 0
			if (count == 4 && first > 0 && first < 224 && first != 127) {
				print $i
				exit
			}
		}
	}
')
[ -n "$server_ip" ] || fail "container has no non-loopback IPv4 address"

free_port() {
	python3 - "$1" <<'PY'
import socket
import sys

host = sys.argv[1]
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.bind((host, 0))
    print(listener.getsockname()[1])
PY
}

allocate_ports() {
	tries=0
	while [ "$tries" -lt 50 ]; do
		server_port=$(free_port 0.0.0.0)
		backend_port=$(free_port 127.0.0.1)
		forward_port=$(free_port 127.0.0.1)
		transparent_tcp_port=$(free_port 0.0.0.0)
		if [ "$server_port" != "$backend_port" ] &&
			[ "$server_port" != "$forward_port" ] &&
			[ "$server_port" != "$transparent_tcp_port" ] &&
			[ "$backend_port" != "$forward_port" ] &&
			[ "$backend_port" != "$transparent_tcp_port" ] &&
			[ "$forward_port" != "$transparent_tcp_port" ]; then
			return 0
		fi
		tries=$((tries + 1))
	done
	return 1
}

allocate_ports || fail "could not allocate distinct loopback test ports"

node_section=h2
node_name=h2-harness
node_key_id=h2-harness
node_server="$server_ip:$server_port"
node_server_name=candy-h2.test
node_server_pin="sha256:$cert_pin"
node_auth=$secret
node_carrier=tcp
node_internal_profile=tcp-h2-v1
node_internal_profile_digest=8065837274a2d239a2c91f5d35495cf808dae2864e48f86b6a21f1cb05251d66
node_port_hopping_interval=300

client_mode=rule
client_runtime_mode=fallback
client_dns_remote=0
client_dns_mode=smart
client_dns_split=1
client_dns_unknown_strategy=parallel-validate
client_dns_answer_geo_validate=1
client_dns_domestic_resolvers='system,223.5.5.5:53,119.29.29.29:53'
client_dns_foreign_strategy=through-selected-node
client_dns_egress_resolver=9.9.9.9:53
client_dns_bootstrap_resolvers='system,223.5.5.5:53'
client_dns_cache=1
client_dns_cache_max_entries=64
client_dns_bind_answers_to_route=1
client_dns_ttl_cap_seconds=180
client_dns_negative_ttl_seconds=30
client_performance_mode=auto
client_lanes=auto
client_udp_client_multiplier=1
client_udp_server_multiplier=1
client_bypass_china_ip=0
client_redirect_tcp=1
client_redirect_udp=0
client_block_quic=1
client_transparent_tcp_port=$transparent_tcp_port
client_transparent_udp_port=12346

# ---------------------------------------------------------------------------
# OpenWrt-only mocks
# ---------------------------------------------------------------------------

config_get() {
	var=$1
	section=$2
	option=$3
	default=${4:-}
	value=$default
	case "$section:$option" in
		client:enabled) value=1 ;;
		client:mode) value=$client_mode ;;
		client:runtime_mode) value=$client_runtime_mode ;;
		client:dns_remote) value=$client_dns_remote ;;
		client:dns_mode) value=$client_dns_mode ;;
		client:dns_split) value=$client_dns_split ;;
		client:dns_unknown_strategy) value=$client_dns_unknown_strategy ;;
		client:dns_answer_geo_validate) value=$client_dns_answer_geo_validate ;;
		client:dns_domestic_resolvers) value=$client_dns_domestic_resolvers ;;
		client:dns_foreign_strategy) value=$client_dns_foreign_strategy ;;
		client:dns_egress_resolver) value=$client_dns_egress_resolver ;;
		client:dns_bootstrap_resolvers) value=$client_dns_bootstrap_resolvers ;;
		client:dns_cache) value=$client_dns_cache ;;
		client:dns_cache_max_entries) value=$client_dns_cache_max_entries ;;
		client:dns_bind_answers_to_route) value=$client_dns_bind_answers_to_route ;;
		client:dns_ttl_cap_seconds) value=$client_dns_ttl_cap_seconds ;;
		client:dns_negative_ttl_seconds) value=$client_dns_negative_ttl_seconds ;;
		client:performance_mode) value=$client_performance_mode ;;
		client:lanes) value=$client_lanes ;;
		client:udp_client_multiplier) value=$client_udp_client_multiplier ;;
		client:udp_server_multiplier) value=$client_udp_server_multiplier ;;
		client:bypass_china_ip) value=$client_bypass_china_ip ;;
		client:redirect_tcp) value=$client_redirect_tcp ;;
		client:redirect_udp) value=$client_redirect_udp ;;
		client:block_quic) value=$client_block_quic ;;
		client:transparent_tcp_port) value=$client_transparent_tcp_port ;;
		client:transparent_udp_port) value=$client_transparent_udp_port ;;
		h2:enabled) value=1 ;;
		h2:name) value=$node_name ;;
		h2:key_id) value=$node_key_id ;;
		h2:server) value=$node_server ;;
		h2:server_name) value=$node_server_name ;;
		h2:server_pin) value=$node_server_pin ;;
		h2:auth) value=$node_auth ;;
		h2:carrier) value=$node_carrier ;;
		h2:internal_profile) value=$node_internal_profile ;;
		h2:internal_profile_digest) value=$node_internal_profile_digest ;;
		h2:port_hopping_interval_seconds) value=$node_port_hopping_interval ;;
		Proxy:name) value=Proxy ;;
		Proxy:type) value=select ;;
		rule_match:value) value='MATCH,Proxy' ;;
		forward_echo:network) value=tcp ;;
		forward_echo:local) value="127.0.0.1:$forward_port" ;;
		forward_echo:target) value="127.0.0.1:$backend_port" ;;
	esac
	eval "$var=\$value"
}

config_get_bool() {
	config_get "$@"
}

config_list_foreach() {
	section=$1
	option=$2
	callback=$3
	case "$section:$option" in
		Proxy:node) "$callback" "$node_section" ;;
		h2:port_hopping_port) return 0 ;;
	esac
}

config_foreach() {
	callback=$1
	type=$2
	case "$type" in
		node) "$callback" "$node_section" ;;
		group) "$callback" Proxy ;;
		rule) "$callback" rule_match ;;
		forward) "$callback" forward_echo ;;
		*) return 1 ;;
	esac
}

config_load() {
	test "$1" = candy
}

# The harness never mutates /etc/config or runs UCI migrations.  Returning
# success with no output is enough for the real migration guards to no-op.
uci() {
	return 0
}

cat >"$tmp/bin/jsonfilter" <<'EOF'
#!/bin/sh
set -eu

file=
expression=
while [ "$#" -gt 0 ]; do
	case "$1" in
		-i)
			file=$2
			shift 2
			;;
		-e)
			expression=$2
			shift 2
			;;
		*)
			shift
			;;
	esac
done

[ -n "$expression" ] || exit 1
case "$expression" in
	'@')
		query='.'
		;;
	'@.ok')
		query='if has("ok") then .ok else empty end'
		;;
	'@.mode')
		query='.mode // empty'
		;;
	'@.error_code')
		query='.error_code // empty'
		;;
	'@.generation')
		query='.generation // empty'
		;;
	'@.config_sha256')
		query='.config_sha256 // empty'
		;;
	'@.last_reload.config_sha256')
		query='.last_reload.config_sha256 // empty'
		;;
	'@.updated_unix_ms')
		query='.updated_unix_ms // empty'
		;;
	'@.state')
		query='.state // empty'
		;;
	'@.source')
		query='.source // empty'
		;;
	'@.reason')
		query='.reason // empty'
		;;
	'@.nodes[*].name')
		query='.nodes[]?.name // empty'
		;;
	'@.nodes[*].carrier')
		query='.nodes[]?.carrier // empty'
		;;
	'@.nodes[*]["internal-profile"]')
		query='.nodes[]?["internal-profile"] // empty'
		;;
	'@.nodes[*]["internal-profile-digest"]')
		query='.nodes[]?["internal-profile-digest"] // empty'
		;;
	'@.nodes[0].name')
		query='.nodes[0].name // empty'
		;;
	'@.nodes[1].name')
		query='.nodes[1].name // empty'
		;;
	*)
		exit 4
		;;
esac
if [ -n "$file" ]; then
	exec jq -r "$query" "$file"
fi
exec jq -r "$query"
EOF
chmod 0755 "$tmp/bin/jsonfilter"

# ---------------------------------------------------------------------------
# Load the real Runtime, then redirect only host state paths
# ---------------------------------------------------------------------------

. "$repo_root/openwrt/client/packages/candy-client/candy.init"

RUNTIME_DIR=$tmp/runtime
RUNTIME_CONFIG=$RUNTIME_DIR/runtime.json
RUNTIME_NEXT_CONFIG=$RUNTIME_DIR/runtime.next.json
CANDY_CONTROL_SOCKET=$RUNTIME_DIR/control.sock
CANDY_GENERATION_FILE=$RUNTIME_DIR/generation
CANDY_FIREWALL_STATE_FILE=$RUNTIME_DIR/firewall.state
CANDY_PASSIVE_STATUS_FILE=$RUNTIME_DIR/passive-status.json
CANDY_READY_FILE=$RUNTIME_DIR/client.ready
LOG_FILE=$tmp/candy.log
TRAFFIC_LOG_FILE=$tmp/candy-traffic.log
NODE_STATUS_FILE=$tmp/candy.nodes
STATUS_PROBE_LOCK_DIR=$tmp/status-probe.lock
CANDY_LIFECYCLE_FILE=$tmp/candy.lifecycle
CANDY_FAULT_STATE_FILE=$tmp/candy-fault.json
CANDY_CLIENT_BIN=$repo_root/openwrt/client/packages/candy-client/candy-client
CANDY_CORE_BIN=$core_bin
export CANDY_CORE_BIN
CANDY_SERVICE_LOCK_DIR=$tmp/service.lock
CANDY_DNS_LISTEN=127.0.0.1:15353
CANDY_PROVIDER_ACTIVATION_PENDING=$tmp/provider-activation.pending
NETWORK_APPLY_LOCK_DIR=$tmp/network-apply.lock
GEO_ETC_RULESETS_DIR=$tmp/rulesets/etc
GEO_SHARE_RULESETS_DIR=$tmp/rulesets/share
GEO_RUNTIME_RULESETS_DIR=$tmp/rulesets/runtime
DNS_ETC_RULESETS_DIR=$tmp/rulesets/etc
DNS_SHARE_RULESETS_DIR=$tmp/rulesets/share
DNS_RUNTIME_RULESETS_DIR=$tmp/rulesets/runtime
CONFIG_FILE=$tmp/uci/candy
LEGACY_CONFIG_FILE=$tmp/uci/carrier
FW4_INCLUDE_DIR=$tmp/fw
FW4_INCLUDE=$tmp/fw/90-candy.nft
DNSMASQ_CONF_GLOB=$tmp/dnsmasq.conf.*
CANDY_INIT_SELF=/bin/false
CANDY_RUNTIME_HEALTH_CHECK=/bin/false
PATH=$tmp/bin:$PATH
export PATH

mkdir -p "$RUNTIME_DIR" "$GEO_ETC_RULESETS_DIR" "$GEO_SHARE_RULESETS_DIR" \
	"$GEO_RUNTIME_RULESETS_DIR" "$DNS_ETC_RULESETS_DIR" "$DNS_SHARE_RULESETS_DIR" \
	"$DNS_RUNTIME_RULESETS_DIR" "$CANDY_SERVICE_LOCK_DIR"

# OpenWrt firewall/dnsmasq/status surfaces are outside this harness.  These
# are the only runtime functions replaced after sourcing the real service.
apply_firewall() { return 0; }
apply_dns() { return 0; }
refresh_node_status_fast() { :; }
run_detached_direct_command() { :; }

# ---------------------------------------------------------------------------
# Helpers and static validation
# ---------------------------------------------------------------------------

wait_for_passive_status() {
	waited=0
	while [ "$waited" -lt 300 ]; do
		kill -0 "$run_client_pid" 2>/dev/null ||
			diagnose_and_fail "run_client exited before H2 authentication"
		if [ -s "$CANDY_PASSIVE_STATUS_FILE" ] &&
			jq -e --arg node "$node_name" \
				'.nodes[$node].state == "ready" and
				 .nodes[$node].passive.transport == "h2" and
				 .nodes[$node].passive.profile == "tcp-h2-v1" and
				 .nodes[$node].passive.authenticated == true' \
				"$CANDY_PASSIVE_STATUS_FILE" >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.1
		waited=$((waited + 1))
	done
	diagnose_and_fail "timed out waiting for real H2 authentication"
}

roundtrip() {
	port=$1
	payload=$2
	attempt=0
	while [ "$attempt" -lt 100 ]; do
		if python3 - "$port" "$payload" <<'PY'
import socket
import sys

port = int(sys.argv[1])
payload = sys.argv[2].encode()
with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
    stream.settimeout(10)
    stream.sendall(payload)
    stream.shutdown(socket.SHUT_WR)
    received = bytearray()
    while True:
        chunk = stream.recv(65536)
        if not chunk:
            break
        received.extend(chunk)
if bytes(received) != payload:
    raise SystemExit("H2 TCP roundtrip payload mismatch")
PY
		then
			return 0
		fi
		attempt=$((attempt + 1))
		sleep 0.1
	done
	diagnose_and_fail "real Core H2 TCP roundtrip failed on port $port"
}

assert_h2_profile() {
	file=$1
	jq -e --arg digest "$node_internal_profile_digest" '
		(.nodes | length) == 1 and
		.nodes[0].carrier == "tcp" and
		.nodes[0]["internal-profile"] == "tcp-h2-v1" and
		.nodes[0]["internal-profile-digest"] == $digest and
		(.nodes[0].auth | length) >= 16 and
		(.nodes[0].port_hopping.ports | length) == 0
	' "$file" >/dev/null 2>&1 ||
		diagnose_and_fail "runtime JSON is not the expected H2-only profile: $file"
}

printf '%s\n' "H2 real Core integration harness"
printf '%s\n' "  core: $($core_bin --version 2>/dev/null | tail -n 1)"
printf '%s\n' "  node: $node_name -> $node_server (TLS name $node_server_name)"

# 1. Real generate_config() must produce a profile that real Core accepts.
CANDY_GENERATE_SKIP_STATUS=1 generate_config ||
	diagnose_and_fail "real generate_config rejected the H2 UCI profile"
assert_h2_profile "$RUNTIME_CONFIG"
validate_runtime_config ||
	diagnose_and_fail "real Core rejected the runtime-generated H2 profile"
grep -Fq 'config ok' "$LOG_FILE" ||
	diagnose_and_fail "real Core did not report config ok for the generated profile"
printf '%s\n' "PASS: generate_config -> real Core --check-config"

# 2. Real Core must reject a wrong frozen profile digest.
zero_digest=$(printf '%064d' 0)
jq --arg digest "$zero_digest" \
	'.nodes[0]["internal-profile-digest"] = $digest' \
	"$RUNTIME_CONFIG" >"$tmp/wrong-digest.json"
if "$CANDY_CLIENT_BIN" --config "$tmp/wrong-digest.json" --format candy-json \
	--check-config >"$tmp/wrong-digest.log" 2>&1; then
	diagnose_and_fail "real Core accepted a wrong internal profile digest"
fi
grep -Eiq 'digest|profile' "$tmp/wrong-digest.log" ||
	diagnose_and_fail "real Core rejected the digest without a profile diagnostic"
printf '%s\n' "PASS: real Core rejected a wrong internal profile digest"

# 3. Real Core must reject an empty PSK/auth secret.
jq '.nodes[0].auth = ""' "$RUNTIME_CONFIG" >"$tmp/empty-auth.json"
if "$CANDY_CLIENT_BIN" --config "$tmp/empty-auth.json" --format candy-json \
	--check-config >"$tmp/empty-auth.log" 2>&1; then
	diagnose_and_fail "real Core accepted an empty H2 auth secret"
fi
grep -Eiq 'auth|secret|credential' "$tmp/empty-auth.log" ||
	diagnose_and_fail "real Core rejected the empty secret without an auth diagnostic"
printf '%s\n' "PASS: real Core rejected an empty H2 auth secret"

# 4. Start the real H2 server and a loopback echo backend.
cat >"$tmp/server/server.toml" <<EOF
listen = "0.0.0.0:$server_port"
cert_pem = "$tmp/server/cert.pem"
key_pem = "$tmp/server/key.pem"

[transport]
carrier = "tcp"

[h2]
profile_digest = "$node_internal_profile_digest"
allowed_targets = ["127.0.0.1:$backend_port", "9.9.9.9:53"]
drain_seconds = 1

[[users]]
key_id = "$node_key_id"
secret = "$secret"
features = ["recommended"]
EOF

"$core_bin" server --config "$tmp/server/server.toml" --check-config \
	>"$tmp/server-check.log" 2>&1 ||
	diagnose_and_fail "real Core rejected the H2 server config"
grep -Fq 'config ok' "$tmp/server-check.log" ||
	diagnose_and_fail "real Core did not report config ok for the H2 server"

cat >"$tmp/backend.py" <<'PY'
import socket
import sys
import threading

port = int(sys.argv[1])

def echo(connection):
    with connection:
        connection.settimeout(15)
        payload = bytearray()
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            payload.extend(chunk)
        connection.sendall(payload)
        connection.shutdown(socket.SHUT_WR)

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen()
        while True:
            connection, _ = listener.accept()
            threading.Thread(target=echo, args=(connection,), daemon=True).start()

main()
PY
python3 "$tmp/backend.py" "$backend_port" >"$tmp/backend.log" 2>&1 &
backend_pid=$!

waited=0
while [ "$waited" -lt 100 ]; do
	python3 - "$backend_port" <<'PY' >/dev/null 2>&1 && break
import socket
import sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.2):
    pass
PY
	sleep 0.1
	waited=$((waited + 1))
done
[ "$waited" -lt 100 ] || diagnose_and_fail "loopback echo backend did not start"

"$core_bin" server --config "$tmp/server/server.toml" >"$tmp/server.log" 2>&1 &
server_pid=$!
waited=0
while [ "$waited" -lt 150 ]; do
	kill -0 "$server_pid" 2>/dev/null ||
		diagnose_and_fail "real H2 server exited during startup"
	python3 - "$server_port" <<'PY' >/dev/null 2>&1 && break
import socket
import sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.2):
    pass
PY
	sleep 0.1
	waited=$((waited + 1))
done
[ "$waited" -lt 150 ] || diagnose_and_fail "real H2 server did not start"
printf '%s\n' "PASS: real H2 server started on 0.0.0.0:$server_port"

# 5. Drive the real run_client supervisor and wait for H2 authentication.
# The production init script is not run with set -e; several supervisor waits
# legitimately return non-zero on shutdown.  Keep the real function intact and
# only disable errexit for this child.
( set +e; run_client ) >"$tmp/client.log" 2>&1 &
run_client_pid=$!
wait_for_passive_status
initial_generation=$(jq -r '.generation' "$CANDY_PASSIVE_STATUS_FILE")
initial_active_sha=$(sha256sum "$RUNTIME_CONFIG" | awk '{print $1}')
printf '%s\n' "PASS: run_client authenticated the real H2 session (generation $initial_generation)"

initial_payload="before-reload-$(date +%s)-$$"
roundtrip "$forward_port" "$initial_payload"
printf '%s\n' "PASS: real H2 TCP forwarding returned the original payload"

# 6. A wrong but valid-length PSK must be rejected without changing the active
# profile or generation.  This exercises Core's live reload preflight.
cp "$RUNTIME_CONFIG" "$tmp/active-before-wrong-psk.json"
node_auth=$wrong_secret
if ( set +e; reload_runtime_locked ); then
	diagnose_and_fail "real Core accepted a wrong H2 PSK during reload"
fi
cmp -s "$tmp/active-before-wrong-psk.json" "$RUNTIME_CONFIG" ||
	diagnose_and_fail "rejected wrong-PSK reload changed the active runtime"
generation_after_wrong_psk=$(jq -r '.generation' "$CANDY_PASSIVE_STATUS_FILE")
[ "$generation_after_wrong_psk" = "$initial_generation" ] ||
	diagnose_and_fail "rejected wrong-PSK reload advanced the Core generation"
[ ! -e "$CANDY_GENERATION_FILE" ] ||
	diagnose_and_fail "rejected wrong-PSK reload persisted a generation file"
waited=0
while [ "$waited" -lt 50 ]; do
	if jq -e '.last_reload.ok == false and
			(.last_reload.error_code | length) > 0' \
		"$CANDY_PASSIVE_STATUS_FILE" >/dev/null 2>&1; then
		break
	fi
	sleep 0.1
	waited=$((waited + 1))
done
[ "$waited" -lt 50 ] ||
	diagnose_and_fail "wrong-PSK reload did not publish a failed Core ACK"
grep -Eq 'runtime reload (rejected|request failed)|node_reconcile_failed|H2 reload preflight' \
	"$LOG_FILE" ||
	diagnose_and_fail "wrong-PSK reload did not produce a rejection diagnostic"
roundtrip "$forward_port" "after-wrong-psk-$$"
printf '%s\n' "PASS: real Core rejected a wrong H2 PSK and preserved the active session"

# 7. A policy-only change must be ACKed, promoted, and advance generation
# without replacing the client process.
node_auth=$secret
client_dns_cache_max_entries=128
if ! ( set +e; reload_runtime_locked ); then
	diagnose_and_fail "real Core rejected the hot-policy H2 reload"
fi
jq -e '.dns.cache.max_entries == 128' "$RUNTIME_CONFIG" >/dev/null ||
	diagnose_and_fail "hot-policy reload did not promote the new runtime profile"
assert_h2_profile "$RUNTIME_CONFIG"

waited=0
while [ "$waited" -lt 100 ]; do
	reloaded_active_sha=$(sha256sum "$RUNTIME_CONFIG" | awk '{print $1}')
	reloaded_generation=$(jq -r '.generation' "$CANDY_PASSIVE_STATUS_FILE")
	if jq -e --arg sha "$reloaded_active_sha" --argjson generation "$reloaded_generation" '
			.generation == $generation and
			.config_sha256 == $sha and
			.last_reload.ok == true and
			.last_reload.generation == $generation and
			.last_reload.config_sha256 == $sha and
			.last_reload.mode != "cold-network"
		' "$CANDY_PASSIVE_STATUS_FILE" >/dev/null 2>&1; then
		break
	fi
	sleep 0.1
	waited=$((waited + 1))
done
[ "$waited" -lt 100 ] ||
	diagnose_and_fail "real Core did not publish the successful reload ACK"

[ "$reloaded_generation" -gt "$initial_generation" ] ||
	diagnose_and_fail "hot-policy reload did not advance the Core generation"
[ "$(cat "$CANDY_GENERATION_FILE")" = "$reloaded_generation" ] ||
	diagnose_and_fail "Runtime generation file does not match the Core ACK"
[ "$reloaded_active_sha" != "$initial_active_sha" ] ||
	diagnose_and_fail "hot-policy reload did not change the active config hash"
applied_mode=$(sed -n 's/.*runtime configuration applied in \([^ ]*\) mode.*/\1/p' \
	"$LOG_FILE" | tail -n 1)
case "$applied_mode" in
	hot-policy|node-reconcile|unchanged) ;;
	*) diagnose_and_fail "unexpected real Core reload mode: ${applied_mode:-missing}" ;;
esac
kill -0 "$run_client_pid" 2>/dev/null ||
	diagnose_and_fail "run_client exited during the managed H2 reload"
roundtrip "$forward_port" "after-hot-reload-$$"
printf '%s\n' "PASS: real Core ACKed a $applied_mode H2 reload"
printf '%s\n' "PASS: promoted config hash $reloaded_active_sha, generation $reloaded_generation"
printf '%s\n' "PASS: run_client stayed alive and the H2 data plane remained usable"
printf '%s\n' "H2 real Core integration PASS"
