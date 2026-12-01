# Internal TCP H2 activation contract

Status: staged integration; ordinary TCP/UDP/auto production activation remains
blocked. This contract does not announce H2 support in a signed release.

The public node choices remain `tcp`, `udp`, and `auto`. Deployment-generated
metadata selects an internal appearance implementation. Users must not need to
choose an imitation profile, provide a digest, or opt into a new protocol name.

## Staged Meta PSK boundary

The Meta Candy outbound accepts the internal generated fields
`internal-profile = tcp-h2-v1` and `internal-profile-digest`, a 32-byte lowercase
hex digest. They must occur together. This stage requires `carrier = tcp` and a
normal PSK identity. The digest is an authenticated binding supplied by the
deployment; it is not yet an implemented capability negotiation or a catalog of
supported profiles. An absent pair retains the previous native implementation.
Unknown profiles, malformed digests, `udp`/`auto`, insecure TLS, ECH, port
hopping, UDP advertisement, and incompatible explicit ALPN must be rejected.

The selected implementation uses TLS 1.3 and ALPN `h2`, preserving the configured
server name, pin or WebPKI verification, key ID, and secret. Its socket must be
opened through the outbound's normal dialer so interface selection, routing
marks, and socket protection remain effective. TLS identity, profile, proof,
and authorization failures must never trigger native substitution or PSK
substitution for Cloud Grant authentication.

The staged Meta implementation opens a separate connection per target. Challenge
and target proof use the same verified connection and exporter. Target proof
binds profile digest, request path, session ID, and canonical target. It neither
retries an ambiguous request nor replays a business session. Read/write
deadlines may bound application operations; there is no added data rate or
session lifetime cap. Per-target TLS cost means connection pooling and throughput
acceptance remain blockers.

The staged Meta path does not publish an authenticated passive transport status
or readiness record. Its native `ClientStatus` view is empty. Runtime health and
diagnostics must not treat that view as evidence of an authenticated H2 route.
Idle readiness, loss detection and profile-aware telemetry remain required.

## OpenWrt deployment boundary

The OpenWrt init validator accepts the internal pair only in a normal `node`.
It requires `carrier = tcp`, the exact frozen profile ID `tcp-h2-v1`, the exact
digest
`8065837274a2d239a2c91f5d35495cf808dae2864e48f86b6a21f1cb05251d66`,
and no `port_hopping_port` entries. Missing, one-sided, unknown, wrong-digest,
non-TCP and port-hopping pairs fail configuration generation. No new UCI option
exposes H2: deployment-generated metadata is passed through the ordinary proxy
configuration. Nodes without the pair, including default UDP and auto nodes,
retain native encoding and behavior.

This gate authorizes the ordinary byte-stream proxy path only. It does not
authorize, infer or select H2 for a CloudGrant/SD-WAN activation.

## CloudGrant SD-WAN boundary

`candy-cloud-sync::render_transport_config` renders a CloudGrant transport for
the SD-WAN private TUN path. It writes `auth_profile = "cloud_grant_v1"`, the
Grant envelope and signing key, plus `[transport]`; it emits neither
`internal-profile` nor `internal-profile-digest`. `carrier = tcp` describes the
native transport carrying the SD-WAN IP tunnel and is not evidence of H2
support. Do not translate that candidate into H2.

The staged H2 implementation is a byte-stream TCP proxy. SD-WAN consumes an
IP/TUN data plane, and Core's H2 server currently rejects `[sdwan]`, `--tun-fd`
and `--status`. H2 CloudGrant process coverage
(`apps/candy-core/tests/h2_cloud_process.rs`) validates that process contract
only; it does not activate or migrate the Runtime Cloud sync path. Until a
separate byte-stream CloudGrant transport is designed and authorized, Cloud
discovery and CloudGrant candidates remain native TCP and must not advertise
H2 capability.

## Remaining integration boundaries

| Boundary | Required production change |
| --- | --- |
| Core multinode client | Staged PSK metadata, H2 selection, authenticated publication, ordinary TCP and DNS-over-TCP routing are implemented; GOAWAY reconnect, mixed native UDP routing and passive H2 status remain required. |
| Core ordinary server | Select H2 through authenticated deployment capability metadata, with existing target authorization and Runtime session ownership. |
| Runtime Cloud discovery | Keep SD-WAN candidates native TCP; any future H2 capability must target a separate byte-stream path and cannot be inferred from `carrier = tcp`. |
| Runtime Cloud Grant | H2 byte-stream CloudGrant remains unimplemented at the Runtime layer; the Core process test alone does not activate the SD-WAN TUN path. |
| UDP over H2 | Specify datagram framing, destination/session isolation, cancellation, DNS behavior and ownership before advertising UDP support. |
| Auto selection | Compare only authenticated, capability-compatible candidates; retain failure classification and existing sessions when selecting new connections. |
| Signed release | Bind supported profile implementations and capabilities into manifest/core-info verification and rollback compatibility. |

Runtime's current `candy-cloud-sync::render_transport_config` emits
`auth_profile = cloud_grant_v1`, a pinned server identity and signed transport
preset. That configuration is not compatible with the standalone PSK H2 proof.
The current process API forwards protocol options to Core and cannot infer or
authorize a profile switch from `carrier = tcp` alone.

## Required acceptance

The staged Core routing run reports four real TLS/H2 tests passed, including an
ordinary JSON node through the multinode listener, exact TCP half-close, DNS
framing and route selection, publication ownership and node withdrawal after
server loss. These targeted tests do not establish continuous GOAWAY recovery,
mixed UDP routing, OpenWrt deployment activation or production release readiness.

The OpenWrt init test must cover the exact frozen pair, wrong digest, one-sided
metadata, non-TCP carrier and port-hopping rejection while preserving unset
UDP/auto nodes. This validates configuration gating only, not a live H2 route.

Real Meta outbound tests must traverse `NewCandy` and `DialContext`, rather than
only the standalone H2 transport helper. Verify exact concurrent payloads and
half-close, socket-protection enforcement, pin/PSK/profile refusal before backend
admission, UDP capability refusal, close during blocked setup/read/write, and
legacy native nodes without the generated fields. Add Core multinode TCP/DNS
and transparent routing, a separate Runtime byte-stream CloudGrant activation,
UDP sessions, auto selection and reconnect/GOAWAY coverage before production
activation. Configured-process standalone and CloudGrant process tests are
supporting evidence only.
