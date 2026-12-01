# H2 Real-Core Integration Harness

Status: non-production integration evidence. This harness does not claim a
signed release, WAN validation, or production readiness.

The harness exercises the OpenWrt H2 path end to end:

`candy.init UCI stubs -> real generate_config() -> real Core --check-config -> real run_client() -> real H2 server -> real reload_runtime_locked()`

It is intentionally separate from `openwrt/client/tests/init_config_test.sh`.
The existing green shell test is not modified.

## Files

- `scripts/h2_real_core_integration_test.sh` - container-side harness.
- `scripts/h2_real_core_integration_test.ps1` - Windows host convenience
  wrapper that creates the required Docker container.

## Prerequisites

- Docker Engine or Docker Desktop with a reachable daemon.
- The verification image `candy-core-session:verify`.
- A read-only Docker volume named `candy-core-native-target` containing the
  existing debug Core at `/target/debug/candy-core`.
- The Core volume's debug binary must expose Process API v1. The harness checks
  `candy-core runtime-api-version` and skips if it is unavailable or different.
- `jq`, `openssl`, and `python3` inside the verification image. These are
  present in `candy-core-session:verify`.

The harness does not compile Rust. It runs the existing debug binary from the
Core volume.

It is not wired into `scripts/verify.sh`, because the default static verify does
not require Docker or the real Core volume. Run it explicitly when that
infrastructure is available.

## Run

Windows PowerShell:

```powershell
cd C:\Users\hyc\Documents\candy\candy-runtime
.\scripts\h2_real_core_integration_test.ps1
```

POSIX host with Docker:

```sh
cd candy-runtime
sh scripts/h2_real_core_integration_test.sh
```

The POSIX script detects that `/target/debug/candy-core` is not present on the
host and re-executes itself with `docker run --rm`, mounting the Runtime
checkout read-only at `/work` and the Core volume read-only at `/target`.

To make missing infrastructure a hard failure instead of a skip:

```powershell
$env:CANDY_RUNTIME_H2_REAL_CORE_REQUIRED = '1'
.\scripts\h2_real_core_integration_test.ps1
```

Optional overrides:

- `CANDY_H2_CORE_VOLUME` - Core volume name. Default:
  `candy-core-native-target`.
- `CANDY_H2_CORE_IMAGE` - verification image. Default:
  `candy-core-session:verify`.
- `CANDY_H2_CORE_BIN` - Core binary path inside the execution environment.
  Default: `/target/debug/candy-core`.

## What Is Verified

1. **Runtime generation and Core validation**
   - The harness loads the real `candy.init`.
   - The UCI stubs describe one H2 node with:
     - `carrier=tcp`
     - `internal_profile=tcp-h2-v1`
     - the frozen digest
       `8065837274a2d239a2c91f5d35495cf808dae2864e48f86b6a21f1cb05251d66`
     - nonempty key id and PSK/auth
     - no port-hopping ports
   - It calls the real `generate_config` and then the real
     `validate_runtime_config` path, which invokes
     `candy-core client --config <json> --format candy-json --check-config`.
   - Success requires the real Core's `config ok` output.

2. **Wrong-digest rejection**
   - The generated JSON is copied and the internal profile digest is changed to
     an all-zero digest.
   - The real Core `--check-config` must reject it. This proves validation is
     performed by Core, not only by `candy.init`.

3. **Empty-PSK rejection**
   - A second copy sets `auth` to the empty string.
   - The real Core must reject the profile with an auth/secret diagnostic.

4. **Live H2 authentication and forwarding**
   - The harness generates an ephemeral RSA certificate and PSK.
   - A real `candy-core server` starts with the frozen H2 profile digest and
     loopback `allowed_targets`.
   - Core rejects loopback/non-routable node endpoints during production-value
     validation, so the H2 server binds `0.0.0.0` and the Runtime node uses the
     container's non-loopback IPv4. The echo backend and the client forward
     listener remain loopback-only.
   - A loopback echo backend is started.
   - The real `run_client` starts the real Core client through the production
     `candy-client` launcher with the H2 OpenWrt flags (`--platform openwrt`,
     passive status, control socket). `CANDY_CORE_BIN` points the launcher at
     the mounted debug Core.
   - The harness waits for the passive status to report:
     - node state `ready`
     - passive transport `h2`
     - profile `tcp-h2-v1`
     - `authenticated=true`
   - It performs a TCP roundtrip through the Runtime-generated forward to prove
     the H2 data plane is usable.

5. **Live wrong-PSK rejection**
   - The PSK is changed to a different valid-length ephemeral secret.
   - The real `reload_runtime_locked` must fail.
   - The active runtime JSON must be byte-for-byte unchanged.
   - The Core generation must not advance and no Runtime generation file may be
     persisted.
   - A TCP roundtrip after the rejection proves the active H2 session survived.

6. **Managed hot-policy reload**
   - A policy-only change is made (`dns_cache_max_entries` 64 -> 128).
   - The real `reload_runtime_locked` must succeed.
   - The active runtime JSON must contain the promoted policy and remain an H2
     profile.
   - The passive status must report:
     - `last_reload.ok=true`
     - the active config SHA-256
     - the matching `last_reload.generation`
     - a non-`cold-network` mode
   - The new generation must be greater than the initial generation and must
     match the Runtime generation file.
   - `run_client` must still be alive, and a TCP roundtrip must still work.

## Mock Boundary

Only OpenWrt-specific or host-mutating surfaces are mocked:

| Mock | Reason |
| --- | --- |
| `config_get`, `config_get_bool`, `config_foreach`, `config_list_foreach`, `config_load` | They stand in for OpenWrt UCI section/option access. The harness needs deterministic H2 input without an OpenWrt rootfs. |
| `uci` | Returns success with no output so real migration guards no-op. No `/etc/config` writes occur. |
| `jsonfilter` | Not installed in the base verification image; the shim maps only the expressions used by the real Runtime code to equivalent `jq` expressions. |
| `apply_firewall`, `apply_dns` | Production functions would mutate nftables and dnsmasq. The harness does not test host network policy. |
| `refresh_node_status_fast` | Avoids writing OpenWrt status/ruleset state outside the temporary directory. |
| `run_detached_direct_command` | Prevents the supervised client from launching a second init/fail-open process during teardown. |

The following are not mocked:

- `generate_config` and its node/group/rule rendering.
- The production `candy-client` process-API probe and launcher.
- Runtime H2 carrier and digest checks in `candy.init`.
- `run_client` H2 flag selection and supervision.
- `reload_runtime_locked` candidate generation, validation, ACK checks,
  promotion verification, and generation persistence.
- Core JSON parsing and H2 profile validation.
- Core H2 TLS/PSK authentication.
- Core H2 server forwarding.
- Core control-socket reload ACK handling.

## Credentials and Cleanup

- The PSK is generated per run with `openssl rand -hex 24`.
- The TLS key and certificate are generated per run and live only in the
  container's temporary directory.
- No user credentials, production secrets, or release keys are read or
  printed.
- The container is launched with `--rm` and a unique name.
- Runtime state is kept under a `mktemp -d` directory and removed on exit.
- The harness only terminates the server, backend, and `run_client` child it
  started. It does not enumerate or remove unrelated containers.

## Limitations

- This is a loopback/Container-local H2 integration gate, not a WAN test.
- It does not exercise procd, nftables, dnsmasq, OpenWrt firewall policy, or
  the signed release pipeline.
- It does not validate WebPKI; it uses an ephemeral certificate pin.
- It does not test port hopping, because the internal H2 profile rejects it.
- The hot-policy reload uses a DNS cache policy change. It proves the managed
  H2 reload path, ACK, promotion, and generation handling; it is not a broad
  performance or soak test.

## Expected Result

A successful run ends with:

```text
PASS: generate_config -> real Core --check-config
PASS: real Core rejected a wrong internal profile digest
PASS: real Core rejected an empty H2 auth secret
PASS: real H2 server started on 0.0.0.0:<port>
PASS: run_client authenticated the real H2 session (generation 1)
PASS: real H2 TCP forwarding returned the original payload
PASS: real Core rejected a wrong H2 PSK and preserved the active session
PASS: real Core ACKed a hot-policy H2 reload
PASS: promoted config hash <sha256>, generation 2
PASS: run_client stayed alive and the H2 data plane remained usable
H2 real Core integration PASS
```

If Docker, the Core volume, the verification image, or the debug binary is
unavailable, the harness exits successfully with a skip message by default.
Set `CANDY_RUNTIME_H2_REAL_CORE_REQUIRED=1` when the gate must be mandatory.
