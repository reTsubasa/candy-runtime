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
