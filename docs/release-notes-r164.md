# Candy Runtime 0.4.0-r164

Status: release candidate prepared from the Runtime source at the selected
immutable commit; central publication remains a separate release operation.

This revision hardens Core updates on small OpenWrt overlays:

- Check the uncompressed Core bundle size against free space on the Core
  filesystem before extraction. An oversized update now fails with
  `space_insufficient` and the exact KiB shortfall instead of filling the
  overlay and failing with a generic install error.
- Remove Core version directories that are neither `current` nor `previous`
  after a successful activation or rollback, and add an explicit `prune`
  operation. An uninitialized Core root is never pruned, so the only
  recoverable bundle cannot be deleted.
- Preserve the existing signed-bundle, signature, health-check and automatic
  rollback behavior. No protocol, process API, Core API or configuration
  schema changed.

The Runtime executables are unchanged from r163; this revision rebuilds only
the OpenWrt package payload and version metadata. Device evidence for both new
paths was collected with the patched manager on OpenWrt 25.12 ipq40xx and the
automated manager suite runs under BusyBox ash.

The Cloud proxy delivery contract is still absent; this revision makes no
Cloud proxy production claim. The minimum authenticated `proxy_cloudgrant_v1`
delivery described in `docs/proxy-cloudgrant-delivery-gap.md` remains a future
Cloud/Runtime integration requirement.

The previous Runtime release assets remain immutable; this revision requires
fresh package and bundle artifacts from the release workflow.
