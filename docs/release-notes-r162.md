# Candy Runtime 0.4.0-r162

Status: prepared for local build and device acceptance; not published.

Native TCP and automatic carrier clients now request the OpenWrt transport
profile when the installed Core supports it. This applies the existing
platform keepalive, idle detection and receive-window settings to the QUIC
lane in automatic mode. It adds no throughput or session lifetime cap.

Before launch, Runtime checks the generated candidate against the selected
Core with the platform flag. Core 0.3.70 and earlier report a specific legacy
unsupported-flags diagnostic; Runtime retains compatible launch arguments for
that case. Other config or certificate errors stop startup. H2-only managed
reload and native controlled restart behavior are retained.

The change requires the corresponding newer Core to use native stream platform
selection. Runtime remains independently installable with Core 0.3.70. Process
API and Core API remain version 1. The previously published r161 assets are
immutable and are not replaced by this source.

CLI tests, Runtime config/startup tests, real H2 startup and hot reload, strict
Clippy, and the Runtime static checks passed on the implementation source.
The full OpenWrt profile fault-injection/no-replay gate passed on native BWG
Linux in 16.40 seconds. New package installation, WAN timing and rollback must
still be verified before central publication. See
`native-stream-platform-20261201.md` for evidence boundaries.
