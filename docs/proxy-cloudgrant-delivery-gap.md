# Proxy CloudGrant delivery seam

The runtime has a strict local `proxy_grant::activation::ProxyActivationSpec`
and verifies the opaque envelope with Candy Core before starting a proxy
generation. It now persists a private `lease-v1.json` beside that generation.
The lease is written atomically, readiness is accepted only while the lease is
valid, and expiry or malformed lease metadata withdraws the readiness marker
and fails closed.

The Cloud Runtime configuration contract currently cannot populate this seam.
`candy-cloud/crates/cloud-auth/src/routes.rs::RuntimeConfigurationDelivery`
contains SD-WAN projection envelopes, route signing material, compatibility
catalogues, Grant verification keys, and the prepare/commit phase. It does not
contain a proxy listener endpoint, server-name pin, target allowlist, forward
map, or proxy Grant delivery. The Cloud `/v1/access-grants` response contains
only Grant identity, timestamps, replay state, and an opaque envelope. The
opaque proxy Grant verifier deliberately rejects route and DNS policy, so it
cannot supply a target scope.

Consequently the runtime does not invent or infer proxy fields from the SD-WAN
configuration. A future Cloud contract must explicitly deliver and authenticate
the complete activation spec (including target scope) before a caller can use
this seam. Until then, missing or malformed local proxy lease/spec state is
withdrawn and never treated as ready; existing SD-WAN configuration delivery
and activation behavior remain unchanged.

## Minimum contract for the next integration

The Cloud response should add one optional, atomically versioned
`proxy_cloudgrant_v1` object to the signed runtime delivery. It must be absent
for ordinary SD-WAN-only devices, and present only when all fields below are
available from the same authorization snapshot:

- `generation`, `tenant_id`, `device_id`, `device_key_id`, and `node_pool_id`;
- the opaque signed `grant_envelope` plus its `grant_id`, `refresh_after_unix`,
  and `expires_at_unix`;
- the device signing-key reference (the private seed must never be sent by
  Cloud) and the exact Cloud signing-key trust record;
- TCP endpoint, canonical `server_name`, lowercase 64-character certificate
  SHA-256 pin, and the frozen `tcp-h2-v1` profile digest;
- a non-empty exact `target_allowlist` and explicit local `forwards`, where
  every forward target is present in that allowlist.

The Cloud database must derive endpoint, pin, tenant/node-pool scope, and
entitlement from one transactionally current source, then include all of them
in the delivery digest/ETag. Runtime must reject partial objects, unknown
fields, stale generations, mismatched grant identity/scope, uppercase pins,
wildcards, route/DNS policy references, or targets not in the signed scope.
Prepare/commit must stage the complete object before readiness and withdraw the
previous lease if commit, refresh, expiry, or process liveness fails. This is a
contract proposal, not an implementation claim; Cloud and Runtime changes must
land together with signed fixtures and OpenWrt/BWG acceptance evidence.
