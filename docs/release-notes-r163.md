# Candy Runtime 0.4.0-r163

Status: release candidate prepared from the Runtime source at the selected
immutable commit; central publication remains a separate release operation.

This revision hardens the local proxy CloudGrant lease lifecycle:

- Reconcile persisted proxy leases when the Cloud synchronizer starts, so
  stale generations and expired leases are withdrawn before readiness is
  reported.
- Bind the proxy process watchdog to the process start tick as well as the PID,
  preventing PID reuse from keeping an exited proxy generation ready.
- Withdraw proxy leases when the supervised proxy exits or the synchronizer
  stops, while retaining the existing fail-closed behavior for malformed and
  expired lease metadata.

The Cloud proxy delivery contract is still absent. Runtime does not claim
production Cloud proxy activation, infer proxy endpoints or target scope from
the SD-WAN configuration, or publish a CloudGrant proxy integration. The
minimum authenticated `proxy_cloudgrant_v1` delivery described in
`docs/proxy-cloudgrant-delivery-gap.md` remains a future Cloud/Runtime
integration requirement. Existing SD-WAN configuration delivery and native
Runtime behavior remain unchanged.

Process API and Core API remain version 1. The previous Runtime release assets
remain immutable; this revision requires fresh package and bundle artifacts
from the release workflow.
