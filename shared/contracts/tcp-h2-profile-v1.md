# Internal TCP H2 activation contract

Status: staged integration; ordinary TCP/UDP/auto production activation remains
blocked. This contract does not announce H2 support in a signed release.

The public node choices remain `tcp`, `udp`, and `auto`. Deployment-generated
metadata selects an internal appearance implementation. Users must not need to
choose an imitation profile, provide a digest, or opt into a new protocol name.

## Staged Meta PSK boundary

The Meta Candy outbound accepts the internal generated fields
`internal-profile = tcp-h2-v1` and `internal-profile-digest`. They must occur
together, and the only accepted digest is the frozen 32-byte lowercase hex value
`8065837274a2d239a2c91f5d35495cf808dae2864e48f86b6a21f1cb05251d66`.
The frozen pair is deployment-generated, but it is an authenticated binding
rather than freely selected profile metadata, capability negotiation or a
catalog of supported profiles. This stage requires `carrier = tcp` and a normal
PSK identity. An absent pair retains the previous native implementation.
Unknown profiles, wrong or malformed digests, `udp`/`auto`, insecure TLS, ECH,
port hopping, UDP advertisement and incompatible explicit ALPN must be rejected.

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
Grant envelope and signing key, plus `[transport]`; it emits none of
`internal-profile`, `internal-profile-digest` or `carrier`. Core defaults the
missing carrier to UDP, so these candidates stay on the existing native
UDP/QUIC path. Do not translate that candidate into H2 or infer H2 from its
transport preset or endpoint.

The staged H2 implementation is a byte-stream TCP proxy. SD-WAN consumes an
IP/TUN data plane, and Core's H2 server currently rejects `[sdwan]`, `--tun-fd`
and `--status`. Core supports H2 CloudGrant for byte-stream processes;
`apps/candy-core/tests/h2_cloud_process.rs` exercises that contract. That support
does not make the SD-WAN private-TUN path H2-capable. Runtime lacks an independent
byte-stream CloudGrant configuration and authorization/permission mapping, so
Cloud discovery and CloudGrant candidates must remain on the existing native
UDP/QUIC path and must not advertise H2 capability.

## Remaining integration boundaries

| Boundary | Required production change |
| --- | --- |
| Core multinode client | Staged PSK metadata, H2 selection, authenticated publication, ordinary TCP and DNS-over-TCP routing, GOAWAY recovery and mixed native UDP routing are implemented; 6/6 real `h2_managed::tests` pass. WAN, transparent routing, passive H2 status and reload acceptance remain required. |
| Core ordinary server | Select H2 through authenticated deployment capability metadata, with existing target authorization and Runtime session ownership. |
| Runtime Cloud discovery | Keep SD-WAN candidates on the existing native UDP/QUIC path. `render_transport_config` has no `carrier` field and Core defaults UDP; H2 cannot be inferred from the transport preset or endpoint. |
| Runtime Cloud Grant | Core supports H2 CloudGrant on a byte-stream process path, but Runtime still needs independent byte-stream configuration plus authorization/permission mapping before any Cloud activation. |
| UDP over H2 | Specify datagram framing, destination/session isolation, cancellation, DNS behavior and ownership before advertising UDP support. |
| Auto selection | Compare only authenticated, capability-compatible candidates; retain failure classification and existing sessions when selecting new connections. |
| Signed release | Bind supported profile implementations and capabilities into manifest/core-info verification and rollback compatibility. |

Runtime's current `candy-cloud-sync::render_transport_config` emits
`auth_profile = cloud_grant_v1`, a pinned server identity and signed transport
preset, but no `carrier`; Core therefore defaults the SD-WAN candidate to UDP.
Core supports H2 CloudGrant on a byte-stream process path, while Runtime has no
independent byte-stream CloudGrant configuration or authorization/permission
mapping. The current process API forwards protocol options to Core and cannot
infer or authorize an H2 profile switch from a Cloud SD-WAN candidate.

## Required acceptance

The staged Core managed routing run reports 6/6 real `h2_managed::tests` passed,
including an ordinary JSON node through the multinode listener, exact TCP
half-close, DNS framing and route selection, publication ownership, node
withdrawal after server loss, GOAWAY recovery and mixed native UDP routing.
WAN, transparent routing, passive H2 status and reload acceptance remain
unverified, as does production release readiness.

The OpenWrt init test must cover the exact frozen pair, wrong digest, one-sided
metadata, non-TCP carrier and port-hopping rejection while preserving unset
UDP/auto nodes. This validates configuration gating only, not a live H2 route.

Real Meta outbound tests must traverse `NewCandy` and `DialContext`, rather than
only the standalone H2 transport helper. Verify exact concurrent payloads and
half-close, socket-protection enforcement, pin/PSK/profile refusal before backend
admission, UDP capability refusal, close during blocked setup/read/write, and
legacy native nodes without the generated fields. Add WAN and transparent
routing, a separate Runtime byte-stream CloudGrant activation, UDP sessions and
auto selection coverage before production activation. Configured-process
standalone and CloudGrant process tests are supporting evidence only.
