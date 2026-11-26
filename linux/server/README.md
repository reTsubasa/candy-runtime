# Linux server Runtime

`serverd-linux` is a public Runtime launcher. It contains no Candy protocol or
transport implementation and never links private Core source.

## Core process API v1

The active private Core artifact is a native `candy-core` executable. Runtime
uses two stable commands:

```text
candy-core runtime-api-version
candy-core server [server arguments...]
```

`runtime-api-version` must write exactly `1` to standard output and have no
side effects. After that check, the launcher replaces itself with
`candy-core server` using `exec`. The Core process therefore retains the
Runtime PID and receives the original arguments, signals and exit-code
contract without a proxy process.

The default active binary is:

```text
/opt/candy/cores/current/candy-core
```

`CANDY_CORE_BINARY` selects an exact executable. `CANDY_CORE_ROOT` or
`CANDY_CORE_CURRENT_LINK` may change the managed Core location. The launcher
resolves the active symlink before checking compatibility so one invocation
cannot switch Core releases between inspection and execution.

The Linux Runtime package contains only the launcher, systemd unit, installer,
and example configuration. Core artifacts are installed and activated by the
independent Core manager.

## Ordinary Proxy carrier

Set `[transport].carrier` in the ordinary server configuration when both the
selected Core and clients support the requested mode. The `listen` address
defines the port for all enabled listeners.

```toml
listen = "0.0.0.0:18443"

[transport]
carrier = "udp"
```

The public `udp` mode listens on UDP (internally using QUIC by default). `tcp`
listens on TCP. Existing `quic` and `auto` values remain accepted for backwards
compatibility; `auto` opens both listeners on the same port. The Runtime health
check requires the listeners selected by this configuration. A Cloud public
SD-WAN endpoint continues to identify a QUIC/UDP service.

The default `features = ["recommended"]` grants PSK users the permissions
required for `tcp` and legacy `auto`. Custom per-user feature lists must include
`proxy_traffic_v1` for TCP carrier access and `stream_udp_fallback` to carry UDP
traffic on that carrier.

## Candy Cloud and the public SD-WAN endpoint

A Linux server can run its ordinary Candy service and participate in SD-WAN at
the same time. Cloud enrollment alone does not advertise a guessed address.
The inbound QUIC/UDP endpoint must be supplied explicitly as a numeric IP and
the port already configured on a Core listener:

```text
install/install-candy-server.sh \
  --artifact-file /path/to/candy-server-x86_64 \
  --listen 0.0.0.0:18443 \
  --public-endpoint 203.0.113.10:18443
```

IPv6 uses the canonical bracketed form, for example
`[2001:db8::10]:18443`. The installer writes only this value to
`/etc/candy/cloud-sync.env`, owned by `root:candy` with mode `0640`. An upgrade
without `--public-endpoint` preserves the existing file; an explicit value
updates it atomically. Installer rollback restores the previous value.

`candy-cloud-sync.service` reads that environment file. When an enrolled
server has no endpoint, synchronization exits successfully without reading an
identity, publishing transport data, or activating an SD-WAN configuration.
It records the actionable state below instead of silently skipping work:

```json
{
  "state": "waiting_for_public_endpoint",
  "error_code": "public_endpoint_required"
}
```

This waiting state does not stop or modify the ordinary Candy service. After a
valid endpoint is installed, start `candy-cloud-sync.service` or wait for its
timer; Cloud then validates the endpoint port against Core's real listeners
before accepting the transport identity.

All Linux server SD-WAN components use the real state directory
`/var/lib/candy/sdwan`. The service units set both state environment variables,
and Cloud sync also receives an explicit `--state-dir` argument. Runtime
upgrades merge an older real `/etc/candy/sdwan` tree into the canonical path and
also accept the historical `/var/lib/candy/sdwan -> /etc/candy/sdwan` layout.
They preserve matching identity and configuration objects, reject conflicting
objects, and switch `/etc/candy/sdwan` to a compatibility link only after the
upgraded services pass health verification. The canonical path ends as a real
directory; a failed reverse-link migration restores the previous layout.

The shared Linux Runtime defaults also use `/var/lib/candy/sdwan`, and Linux
service units pass that path explicitly. OpenWrt is the intentional platform
exception because its `/var` tree is volatile: its package passes
`/etc/candy/sdwan` explicitly and maintains
`/var/lib/candy/sdwan -> /etc/candy/sdwan` only as a compatibility link.

Cloud configuration generations and server activation directories are
content-addressed immutable history. After successful synchronization the
server keeps at most four entries of each kind by default, always protecting
the `configuration`, `candidate`, and `active` pointer targets. Set
`CANDY_SDWAN_HISTORY_RETAIN` to a value from 2 through 32 when a longer local
rollback window is required.

## Linux kernel limits for SD-WAN QUIC

The server transaction agent establishes a 64 MiB `RLIMIT_MEMLOCK` before it
starts Core. `candy-server.service` therefore sets `LimitMEMLOCK=64M`; no
`CAP_IPC_LOCK` capability is required or granted. The unit also retains an
empty capability bounding set.

Core requests 8 MiB UDP receive and send queues for each QUIC socket. The
installer and Runtime upgrader persist each of `net.core.rmem_max` and
`net.core.wmem_max` as the greater of its current value and 16 MiB in
`/usr/lib/sysctl.d/60-candy-server.conf`, and raise a lower live value before
the service starts. This lets ordinary `SO_RCVBUF` and `SO_SNDBUF` calls meet
the target without granting `CAP_NET_ADMIN` for the force variants. Upgrade
rollback restores both the previous policy file and the previous live values.

For an operator-driven join over SSH, use the repository helper. It supports
both x86-64 and ARM64 servers and never accepts an SSH password:

```text
scripts/join-linux-server-node.sh \
  --bootstrap-file ./candy-node-bootstrap.json \
  --node 203.0.113.10 \
  --user operator \
  --public-endpoint 203.0.113.10:18443
```

## Installing a Core bundle

The packaged `candy-core-manager` consumes the same signed bundle format as
OpenWrt. It does not download or build Core source:

```text
candy-core-manager install CORE_VERSION /path/to/core.tar.gz BUNDLE_SHA256
candy-core-manager activate CORE_VERSION
candy-core-manager status
candy-core-manager rollback
```

Installation verifies the outer SHA-256, the three-file archive layout, the
publisher signature, manifest and executable SHA-256, target OS/architecture/
libc, Process API, Core API, and the executable's `core-info` result.

Activation stops a running server before switching `current` and `previous`,
runs the new Core's server config check and preflight through the Runtime
launcher, then starts the service. The packaged health check additionally
requires systemd to report the service active and the configured UDP listen
port to appear. A validation, startup, or listener-health failure restores both
pointers and restarts the previous Core.

By default signatures are checked with `usign` and
`/etc/candy/core-signing-key.pub`. A deployment can provide an equivalent
executable verifier through `CANDY_CORE_SIGNATURE_VERIFIER`; it receives the
manifest path followed by the signature path.

The manager requires `jq`, `tar`, `readlink`, and either `sha256sum` or
`shasum`. Signature verification additionally requires `usign` and the trusted
public key unless an external verifier is configured.

For a new host, install the Runtime package without enabling the service, use
the packaged manager to install and activate a Core bundle, then install or
enable `candy-server.service`. Subsequent Core activation is online-safe: the
manager coordinates service stop, validation, pointer rollback, and restart.

## Real Core integration gate

The Runtime verification suite includes an optional Linux/amd64 Docker E2E.
When a real private Core executable is supplied, it starts both Runtime
launchers, authenticates a client connection, and verifies TCP forwarding:

```text
CANDY_CORE_BINARY=/absolute/path/to/candy-core scripts/verify.sh
```

The test skips when no Core or Docker daemon is available. CI release jobs can
make either condition fatal with `CANDY_CORE_DOCKER_E2E_REQUIRED=1`. The Core
artifact is copied only into a temporary test directory and is never packaged
or committed by Runtime.

## Ordinary Proxy and SD-WAN coexistence

Coexistence requires Core 0.3.45 or later and Runtime r110 or later. Keep
`candy-server.service` as the Cloud-managed SD-WAN service. The optional
`candy-proxy.service` runs an ordinary PSK listener independently; it is not
automatically enabled by install or upgrade and is never an authentication
fallback for the SD-WAN service.

Use two separate configuration files:

| File | Authentication | Listener |
| --- | --- | --- |
| `/etc/candy/proxy-server.toml` | Ordinary `[[users]]`; no `cloud_auth` or `sdwan` section | Existing Proxy port |
| `/etc/candy/server.toml` | Transport seed with no `[[users]]`; scoped Cloud Grant authentication comes from signed activation | Separate SD-WAN port |

Each file must define its transport limits, certificate and private-key paths.
Protect both files and private keys with root ownership and service-readable
permissions (`root:candy`, mode `0640`). Existing TLS identities can be retained;
PSK secrets never enter the SD-WAN seed or signed activation. Cloud-managed
activation rejection remains fail-closed even while ordinary Proxy is enabled.
The Core rejects overlapping primary or hopping ports, zero ports, missing
Proxy users, and Cloud authentication or SD-WAN settings in the Proxy file.

Site keys and terminal keys are separate trust domains. The SD-WAN listener
learns the Cloud key that signs a Site's Access Grant from its signed activation.
A terminal (end-user device) Grant is signed under a different domain, so its
Cloud signing keys are listed explicitly and never inherited from the Site
activation:

```toml
[cloud_auth]
enabled = true

[[cloud_auth.client_verification_keys]]
key_id = "cloud-client-grant-2026-01"
public_key = "<32 bytes, 64 hex characters or base64>"
```

At most 8 keys are accepted; `key_id` must be unique and at most 64 characters.
Leave the list empty on a Site-only listener: terminal handshakes are then
refused with `terminal_grant_not_configured` instead of trusting anything.

Before migration, back up both service states, the current signed Core and
Runtime versions, configuration files and Cloud endpoint advertisement. Check
host and provider firewall rules and pick an unused UDP port for SD-WAN. Keep
the existing ordinary Proxy address and credentials in `proxy-server.toml`.
Set the transport-only seed's new listen port and `CANDY_PUBLIC_ENDPOINT` in the
Cloud synchronization environment. Let Cloud Sync publish and sign updated
peer projections; never edit signed projections directly.

Validate before starting either service:

```sh
/opt/candy/cores/current/candy-core server isolated-proxy \
  --config /etc/candy/proxy-server.toml \
  --sdwan-config /etc/candy/server.toml --check-config
/opt/candy/cores/current/candy-core server inspect-transport-identity \
  --config /etc/candy/server.toml
systemctl enable --now candy-proxy.service
```

For an existing installation, the signed Runtime bundle upgrade installs the
optional unit. The standalone legacy installer installs only its single
server; use the Runtime bundle upgrade before enabling coexistence.

Core activation records both running services, stops them before switching
the signed Core symlink, and checks both after restarting. A failed startup
restores the previous Core and running services. Inactive Proxy services remain
inactive. Runtime upgrade also backs up/restores the optional unit and its
enablement. Roll back a coexistence migration by restoring the previous
endpoint advertisement and configuration along with compatible binaries;
older Core versions cannot run the isolated Proxy command.

Acceptance requires real PSK traffic through the ordinary endpoint, Cloud
Grant traffic and committed routes through the SD-WAN endpoint, and independent
stop/failure checks in both directions. A listening UDP port alone is not
data-plane acceptance. Verify no `psk_on_cloud_listener` repeats for configured
clients, and no SD-WAN journal or receipt changes when ordinary Proxy fails.
