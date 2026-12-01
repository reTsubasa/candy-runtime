# Native stream platform selection

Status: source changes verified; not included in released Runtime r161.

The Core 0.3.70 native TCP/auto CLI rejects `--platform`. Runtime consequently
omitted it for native stream and mixed node pools. Their QUIC lane inherited
the Linux profile, including a 120-second idle timeout, even on OpenWrt.

Core now accepts an explicit platform on native TCP/auto without enabling
unsupported reload or passive QUIC status flags. JSON uses the existing
platform-derived transport profile. TOML overrides the base profile before
applying explicit receive-window settings, preserving those operator settings.
This uses existing transport parameters; it adds no throughput or connection
lifetime limit.

Runtime validates the exact generated JSON with `--platform openwrt` before
launching native stream pools. If the active older Core reports its specific
unsupported-flags diagnostic, Runtime keeps the legacy launch arguments. Other
validation errors stop startup instead of silently falling back. This allows a
Runtime update to coexist with Core 0.3.70 during independent upgrades.

The existing OpenWrt profile sends keepalive every three seconds and uses a
15-second QUIC idle timeout. That timeout detects an unresponsive path; it is
not a maximum business connection lifetime. The product still classifies
authentication/TLS failures separately and never replays admitted business
data on another carrier.

Verification includes 79 CLI tests, JSON and real legacy-TOML CLI config checks,
Runtime startup tests for supported/legacy/invalid Core behavior, the real H2
Runtime startup/reload harness, strict Clippy for the changed Core crates, and
the Runtime static suite. The verification image initially lacked `lua5.4`
and `rg`; the remaining suites and Linux package test were rerun with those
dependencies installed and passed.

A dual-carrier fault-injection test using the complete unmodified OpenWrt
transport profile passed in 16.38 seconds under Docker and 16.40 seconds on
native BWG Linux. It establishes both carrier promotions, old-stream closure,
new stream success and absence of business replay. It does not establish the
new source's OpenWrt-to-BWG WAN failover latency or a throughput improvement;
those remain device acceptance tasks before publication.

Logs are under the Core checkout's ignored `dist/followup-20261201/` directory:
`cli-final.log`, `toml-platform-final.log`, `openwrt-profile-failover.log`,
`bwg-openwrt-profile.log`, `runtime-h2-integration.log`,
`core-quality-and-cloud-process.log`, `runtime-verify.log` and
`runtime-remaining-verify.log`.
