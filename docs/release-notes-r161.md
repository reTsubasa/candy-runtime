# Candy Runtime 0.4.0-r161

This revision adds staged internal TCP H2 orchestration while retaining native
activation and compatibility with installed Core 0.3.69.

## Changes

- Accept deployment-generated `tcp-h2-v1` metadata only with the frozen profile
  digest, a TCP carrier, a nonempty PSK identity, and no port-hopping entries.
  Missing, one-sided, unknown, wrong-digest, non-TCP, and port-hopping metadata
  remain rejected. Nodes without the internal pair keep their native behavior.
- Run H2-only worker pools with authenticated passive status and the control
  socket enabled. H2-to-H2 policy changes use managed reload instead of
  replacing the active process.
- Verify the managed reload ACK config SHA-256, the promoted active candidate,
  and the persisted generation. Malformed or mismatched ACKs enter fail-open
  without publishing unverified generation state.
- Preserve compatibility with the installed Core's native UDP reload ACK, which
  may omit `config_sha256`. H2 ACKs still require the hash, and any native hash
  that is supplied must be well-formed and match the candidate.
- Preserve schema-1 internal profile metadata carried in Core bundles across
  install, activation, and rollback. Native, mixed, and transport-transition
  reloads retain controlled process replacement.
- Add an explicit real-Core H2 integration harness covering Runtime-generated
  JSON, real Core validation, authentication, TCP forwarding, wrong-PSK
  rejection, managed hot-policy reload, and post-reload data-plane continuity.

## Verification

The Runtime version contract ties `VERSION`, both OpenWrt package revisions,
the release workflow revision and concurrency group, and this release note to
`0.4.0-r161`. Release metadata remains bound to an immutable 40- or 64-character
source commit.

Relevant checks include `scripts/runtime_version_test.sh`,
`scripts/runtime_layout_test.sh`, `packaging/openwrt/tests/runtime_release_test.sh`,
the OpenWrt init and LuCI tests, and the real-Core harness. The harness passed
twice against Core 0.3.69; it must be rerun against the final Core candidate
before release acceptance.

## Boundaries

The internal H2 profile is staged for the ordinary TCP byte-stream path. This
release does not select H2 for the CloudGrant/SD-WAN private TUN path, does not
add UDP over H2 or automatic H2 selection, and does not claim WAN, transparent
routing, device acceptance, signed-release compatibility, or production
readiness. Core remains an independently signed artifact.
