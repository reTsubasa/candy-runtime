use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use candy_runtime_log::structured_eprintln as eprintln;
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};
use reqwest::{
    blocking::{Client, Response},
    header::{CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH},
    StatusCode,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

mod command_probe;
mod grant;
mod invocation;
pub mod proxy_grant;
pub use invocation::SyncControl;
use invocation::{checkpoint, SyncClient};
mod transport_identity;
mod upgrade;

const MAX_PROFILE_BYTES: u64 = 64 * 1024;
const MAX_CONFIGURATION_BYTES: u64 = 3 * 1024 * 1024;
const MAX_ROUTE_ENVELOPE_BYTES: usize = 8 * 1024 * 1024;
const MAX_LOCAL_ROUTE_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_LOCAL_NETWORKS: usize = 64;
const MAX_COMPATIBILITY_GENERATIONS: usize = 32;
const MAX_COMPATIBILITY_PROJECTIONS: usize = 4096;
const LOCAL_ROUTE_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(2);
// Peer listeners and dialers consume the same Cloud generation asynchronously.
// Keep the failed candidate withdrawn, but re-fetch soon enough that the later
// side of a normal rolling activation can wake the earlier side without user action.
const ACTIVATION_REVALIDATION_SECONDS: u64 = 60;
const CONFIGURATION_MEDIA_TYPE: &str = "application/vnd.candy.runtime-configuration.v1+json";
const PUBLIC_ENDPOINT_ENV: &str = "CANDY_PUBLIC_ENDPOINT";
const CLOUD_ENDPOINT_CACHE: &str = "cloud-api-endpoints-v1.json";
const MAX_CLOUD_ENDPOINTS: usize = 16;
// Keep the client window aligned with Cloud's NORMAL_RENEWAL_WINDOW. The
// seven-day device certificate is renewed with a three-day safety margin.
const CERTIFICATE_RENEWAL_WINDOW_SECONDS: i64 = 3 * 24 * 60 * 60;
const CERTIFICATE_RENEWAL_MAX_BACKOFF_SECONDS: u64 = 6 * 60 * 60;
const CORE_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// A single synchronization invocation for a supervisor-owned scheduling task.
/// This synchronous API must run outside the process/event coordination thread.
#[derive(Debug, Clone)]
pub struct SyncOnceOptions {
    pub state_dir: PathBuf,
    pub run_dir: PathBuf,
    pub identity_dir: Option<PathBuf>,
    pub ca_certificate: Option<PathBuf>,
    pub core: Option<PathBuf>,
    pub server_config: Option<PathBuf>,
    pub proxy_config: Option<PathBuf>,
    pub public_endpoints: Vec<SocketAddr>,
}

impl SyncOnceOptions {
    pub fn validate(&self) -> Result<()> {
        self.clone().into_args().map(|_| ())
    }
    fn into_args(self) -> Result<Args> {
        for path in [&self.state_dir, &self.run_dir].into_iter().chain(
            [
                self.identity_dir.as_ref(),
                self.ca_certificate.as_ref(),
                self.core.as_ref(),
                self.server_config.as_ref(),
                self.proxy_config.as_ref(),
            ]
            .into_iter()
            .flatten(),
        ) {
            if !path.is_absolute() {
                bail!("code=cloud_sync_options_invalid module=cloud_sync detail=embedded synchronization paths must be absolute");
            }
        }
        if self.proxy_config.is_some() && self.server_config.is_none() {
            bail!("code=cloud_sync_options_invalid module=cloud_sync detail=proxy configuration requires server configuration");
        }
        Ok(Args {
            state_dir: self.state_dir,
            run_dir: self.run_dir,
            identity_dir: self.identity_dir,
            ca_certificate: self.ca_certificate,
            core: self.core,
            server_config: self.server_config,
            proxy_config: self.proxy_config,
            public_endpoints: self.public_endpoints,
            command: Command::SyncOnce,
            invocation_control: None,
        })
    }
}

/// Reuses the CLI's signing, renewal, candidate and commit-proof state machine.
/// Returns failures to its supervisor; it never exits or starts a retry loop.
pub fn synchronize_once(options: SyncOnceOptions) -> Result<()> {
    let args = options.into_args()?;
    let result = sync_once_with_public_endpoint_env(&args, None);
    if let Err(error) = &result {
        let _ = write_local_sync_status(&args.state_dir, "error", Some(sync_error_code(error)));
    }
    result
}

/// Cancellation is cooperative. In-flight HTTP is bounded by the iteration
/// deadline; subprocess probes check cancellation while draining output.
pub fn synchronize_once_controlled(options: SyncOnceOptions, control: SyncControl) -> Result<()> {
    checkpoint(Some(&control))?;
    let mut args = options.into_args()?;
    args.invocation_control = Some(control);
    let result = sync_once_with_public_endpoint_env(&args, None);
    if let Err(error) = &result {
        let _ = write_local_sync_status(&args.state_dir, "error", Some(sync_error_code(error)));
    }
    checkpoint(args.invocation_control.as_ref())?;
    result
}

fn sync_error_code(error: &anyhow::Error) -> &'static str {
    if error
        .downcast_ref::<invocation::SyncInterrupted>()
        .is_some()
    {
        return "cloud_sync_interrupted";
    }
    if error
        .downcast_ref::<command_probe::ProbeUnavailable>()
        .is_some()
    {
        return "core_probe_unavailable";
    }
    let error_text = format!("{error:#}");
    if error_text.contains("Core") {
        "core_verification_failed"
    } else if error_text.contains("publish") || error_text.contains("atomic") {
        "local_publish_failed"
    } else {
        "cloud_sync_failed"
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "candy-cloud-sync",
    version,
    about = "Candy Cloud Runtime synchronizer"
)]
struct Args {
    #[arg(skip)]
    invocation_control: Option<SyncControl>,
    #[arg(long, default_value = "/var/lib/candy/sdwan")]
    state_dir: PathBuf,
    #[arg(long, default_value = "/run/candy")]
    run_dir: PathBuf,
    #[arg(long)]
    identity_dir: Option<PathBuf>,
    #[arg(long)]
    ca_certificate: Option<PathBuf>,
    #[arg(long)]
    core: Option<PathBuf>,
    #[arg(long)]
    server_config: Option<PathBuf>,
    /// Explicit ordinary Proxy configuration for the shared server listener.
    #[arg(long, requires = "server_config")]
    proxy_config: Option<PathBuf>,
    #[arg(long = "public-endpoint")]
    public_endpoints: Vec<SocketAddr>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    SyncOnce,
    UpgradeOnce,
    UpgradeLoop,
    LocalRuntimeState,
    ProjectLocalRuntimeStatus,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeviceIdentity {
    schema_version: u8,
    cloud_address: String,
    organization_id: Uuid,
    tenant_id: Option<Uuid>,
    site_id: Option<Uuid>,
    #[serde(default)]
    display_name: Option<String>,
    device_id: Uuid,
    device_key_id: Uuid,
    not_after: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateRenewalResponse {
    certificate_der: String,
    certificate_chain_pem: String,
    not_after: String,
    replayed: bool,
}

#[derive(Debug, Serialize)]
struct CertificateRenewalRequest {
    request_id: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CertificateRenewalState {
    schema_version: u8,
    request_id: Uuid,
    failures: u32,
    next_attempt_at_unix: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeProfile {
    organization_id: Uuid,
    organization_name: String,
    tenant_id: Uuid,
    tenant_name: String,
    device_id: Uuid,
    device_key_id: Uuid,
    device_name: String,
    site_id: Option<Uuid>,
    site_name: Option<String>,
    segment_id: Option<Uuid>,
    segment_name: Option<String>,
    attachment_id: Option<Uuid>,
    #[serde(default)]
    peer_sites: Vec<RuntimePeerSiteProfile>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimePeerSiteProfile {
    site_id: Uuid,
    site_name: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CloudEndpointCache {
    schema_version: u8,
    host: String,
    port: u16,
    addresses: Vec<SocketAddr>,
    updated_at_unix: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeConfiguration {
    schema_version: u8,
    #[serde(default = "default_activation_phase")]
    activation_phase: String,
    projection_publication_id: Uuid,
    projection_id: Uuid,
    segment_id: Uuid,
    attachment_id: Uuid,
    segment_generation: u64,
    projection_generation: u64,
    projection_content_hash: String,
    route_signing_key_id: String,
    route_signing_public_key: String,
    segment_snapshot: String,
    site_projection: String,
    peer_projection_catalog: Vec<RuntimePeerProjection>,
    #[serde(default)]
    compatibility_generations: Vec<RuntimeCompatibilityGeneration>,
    grant_verification_keys: Vec<RuntimeGrantVerificationKey>,
}

fn default_activation_phase() -> String {
    "commit".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeCompatibilityGeneration {
    segment_generation: u64,
    segment_content_hash: String,
    segment_snapshot: String,
    peer_projection_catalog: Vec<RuntimePeerProjection>,
}

#[derive(Debug)]
struct DecodedCompatibilityGeneration {
    segment_generation: u64,
    segment: Vec<u8>,
    peer_projections: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimePeerProjection {
    projection_id: Uuid,
    projection_generation: u64,
    projection_content_hash: String,
    site_projection: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeGrantVerificationKey {
    key_id: String,
    ed25519_public_key: String,
    issuer_id: Uuid,
    environment_id: Uuid,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VerifiedControlReport {
    schema_version: u16,
    ok: bool,
    tenant_id: String,
    segment_id: String,
    site_id: String,
    attachment_id: String,
    projection_id: String,
    device_id: String,
    device_key_id: String,
    segment_generation: u64,
    #[serde(default)]
    segment_content_hash: Option<String>,
    #[serde(default)]
    segment_not_before: Option<u64>,
    #[serde(default)]
    segment_stale_until: Option<u64>,
    projection_generation: u64,
    projection_content_hash: String,
    #[serde(default)]
    projection_not_before: Option<u64>,
    #[serde(default)]
    projection_stale_until: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiscoveredControlReport {
    schema_version: u16,
    ok: bool,
    tenant_id: String,
    segment_id: String,
    site_id: String,
    attachment_id: String,
    device_id: String,
    device_key_id: String,
    segment_generation: u64,
    projection_generation: u64,
    route_policy: CorePolicyRef,
    netd: DiscoveredNetd,
    outbound_candidates: Vec<DiscoveredCandidate>,
    inbound_expected: Vec<DiscoveredInbound>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CorePolicyRef {
    policy_id: String,
    generation: u64,
    content_hash: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiscoveredNetd {
    table_id: u32,
    overlay_router_ipv4: String,
    max_inner_mtu: u16,
    local_prefixes: Vec<String>,
    remote_routes: Vec<DiscoveredRoute>,
    underlay_ipv4_exclusions: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiscoveredRoute {
    destination: String,
    #[serde(default = "default_remote_route_kind")]
    kind: String,
    owner_attachment_ids: Vec<String>,
}

fn default_remote_route_kind() -> String {
    "remote".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiscoveredCandidate {
    candidate_id: String,
    peer_site_id: String,
    peer_attachment_id: String,
    kind: String,
    priority: u16,
    endpoint: String,
    node_pool_id: String,
    transport_node_id: String,
    transport_node_key_id: String,
    server_name: String,
    server_cert_sha256: String,
    transport_preset: String,
    authorization: CorePolicyRef,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiscoveredInbound {
    candidate_id: String,
    peer_attachment_id: String,
    endpoint: String,
    node_pool_id: String,
    transport_node_id: String,
    transport_node_key_id: String,
    server_name: String,
    server_cert_sha256: String,
    transport_preset: String,
    authorization_generation: u64,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SyncState {
    schema_version: u8,
    #[serde(default)]
    server_activation_revision: u8,
    #[serde(default)]
    server_configuration_sha256: Option<String>,
    etag: Option<String>,
    configuration_sha256: Option<String>,
    #[serde(default)]
    projection_publication_id: Option<Uuid>,
    #[serde(default)]
    projection_content_hash: Option<String>,
    /// Activation phase associated with `etag`. Conditional 304 responses
    /// must preserve PREPARED until Cloud advances the rollout to COMMIT;
    /// reporting ACTIVE here would make the control plane disagree with the
    /// local Core, which is still running the previous generation.
    #[serde(default)]
    activation_phase: Option<String>,
    #[serde(default)]
    activation_required: bool,
    #[serde(default)]
    activation_rejected_etag: Option<String>,
    #[serde(default)]
    activation_rejected_at_unix: Option<u64>,
}

impl SyncState {
    fn request_policy_resync(&mut self) {
        self.etag = None;
        self.activation_rejected_etag = None;
        self.activation_rejected_at_unix = None;
    }
}

fn local_operation_unavailable(error: &anyhow::Error) -> bool {
    error.downcast_ref::<std::io::Error>().is_some()
        || error.downcast_ref::<reqwest::Error>().is_some()
        || error
            .downcast_ref::<invocation::SyncInterrupted>()
            .is_some()
        || error
            .downcast_ref::<command_probe::ProbeUnavailable>()
            .is_some()
}

#[derive(Debug, Serialize)]
struct SyncResult<'a> {
    schema_version: u8,
    state: &'a str,
    network_ready: bool,
    configuration_changed: bool,
    etag: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct LocalSyncStatus<'a> {
    schema_version: u8,
    state: &'a str,
    updated_at: u64,
    error_code: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct ConfigurationStatus<'a> {
    projection_publication_id: Uuid,
    projection_content_hash: &'a str,
    state: &'a str,
    error_code: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct RuntimeTelemetry<'a> {
    schema_version: u8,
    boot_id: Uuid,
    sequence: u64,
    lifecycle: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    dataplane_phase: Option<&'a str>,
    configured_peers: u32,
    active_peers: u32,
    required_route_owners: u32,
    ready_route_owners: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    route_diagnostics: Option<&'a RuntimeRouteDiagnostics>,
    #[serde(default)]
    failed_route_prefixes: &'a [String],
    fail_open_required: bool,
    last_error_code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error_detail: Option<&'a str>,
    rtt_ms: Option<u32>,
    jitter_ms: Option<u32>,
    packet_loss_ppm: Option<u32>,
    rx_bps: Option<u64>,
    tx_bps: Option<u64>,
    reconnects: Option<u64>,
    path_changes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport_mode: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runtime_generation: Option<u64>,
    /// Generation of the live transport/tunnel graph. This can remain stable
    /// while a policy-only projection is applied in place.
    #[serde(skip_serializing_if = "Option::is_none")]
    tunnel_generation: Option<u64>,
    /// Generation of the active routing policy/projection.
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_generation: Option<u64>,
    paths: &'a [RuntimePathTelemetry],
    #[serde(skip_serializing_if = "Option::is_none")]
    local_networks: Option<&'a [LocalNetworkTelemetry]>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteDiagnosticsFile {
    schema_version: u8,
    generation: u64,
    integrity: String,
    expected_snapshot_sha256: String,
    observed_snapshot_sha256: String,
    expected_routes: u32,
    observed_routes: u32,
    orphaned_routes: u32,
    reconcile_attempts: u64,
    reconcile_successes: u64,
    last_checked_at_unix: u64,
    last_reconciled_at_unix: Option<u64>,
    last_recovered_at_unix: Option<u64>,
    last_recovery_duration_ms: Option<u64>,
    last_error_code: Option<String>,
    probe_state: String,
    probe_targets: u32,
    probe_successes: u32,
    probe_rtt_ms: Option<u32>,
    probe_checked_at_unix: Option<u64>,
    #[serde(default)]
    active_issues: Vec<RuntimeRouteIssue>,
    #[serde(default)]
    last_recovered_issues: Vec<RuntimeRouteIssue>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct RuntimeRouteIssue {
    prefix: String,
    table_id: u32,
    expected_kind: String,
    observed_kind: String,
    reason: String,
    action: String,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeRouteDiagnostics {
    schema_version: u8,
    integrity: String,
    expected_snapshot_sha256: String,
    observed_snapshot_sha256: String,
    expected_routes: u32,
    observed_routes: u32,
    orphaned_routes: u32,
    reconcile_attempts: u64,
    reconcile_successes: u64,
    last_checked_at_unix: u64,
    last_reconciled_at_unix: Option<u64>,
    last_recovered_at_unix: Option<u64>,
    last_recovery_duration_ms: Option<u64>,
    last_error_code: Option<String>,
    probe_state: String,
    probe_targets: u32,
    probe_successes: u32,
    probe_rtt_ms: Option<u32>,
    probe_checked_at_unix: Option<u64>,
    active_issues: Vec<RuntimeRouteIssue>,
    last_recovered_issues: Vec<RuntimeRouteIssue>,
}

#[derive(Debug, Clone, Serialize, Eq, PartialEq)]
struct LocalNetworkTelemetry {
    network_id: String,
    interface_name: String,
    cidr: String,
    address: String,
    kind: &'static str,
}

#[derive(Debug, Serialize, Eq, PartialEq)]
struct RuntimePathTelemetry {
    peer_attachment_id: String,
    candidate_id: Option<String>,
    path_kind: String,
    transport: String,
    connection_epoch: u64,
    rtt_ms: Option<u32>,
    jitter_ms: Option<u32>,
    packet_loss_ppm: Option<u32>,
    rx_bps: Option<u64>,
    tx_bps: Option<u64>,
    reconnects: u64,
    path_changes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    congestion_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ready_streams: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe_misses: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    queue_depth: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    queue_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_ack_seq: Option<u64>,
    streams: Vec<RuntimeStreamTelemetry>,
}

#[derive(Debug, Serialize, Eq, PartialEq)]
struct RuntimeStreamTelemetry {
    slot: u16,
    stream_id: u64,
    state: String,
    generation: u64,
    tx_packets: u64,
    rx_packets: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    tx_frames: u64,
    rx_frames: u64,
    active_flows: u64,
    queue_depth: u64,
    queue_limit: u64,
    queue_peak: u64,
    last_ack_seq: Option<u64>,
    ack_rtt_ms: Option<u32>,
    rx_bps: Option<u64>,
    tx_bps: Option<u64>,
    reset_count: u64,
    decode_errors: u64,
    high_watermark_hits: u64,
    low_watermark_hits: u64,
    blocked_ms: u64,
    send_window_bytes: u64,
    last_tx_monotonic_ms: Option<u64>,
    last_rx_monotonic_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error_code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CoreRuntimeStatus {
    schema_version: u16,
    generation: u64,
    #[serde(default)]
    policy_generation: u64,
    pid: u32,
    lifecycle: String,
    #[serde(default)]
    dataplane_phase: Option<String>,
    configured_peers: u32,
    active_peers: u32,
    required_route_owners: u32,
    ready_route_owners: u32,
    #[serde(default)]
    failed_prefixes: Vec<String>,
    fail_open_required: bool,
    #[serde(default)]
    steering_suspended: bool,
    last_error_code: Option<String>,
    #[serde(default)]
    last_error_detail: Option<String>,
    #[serde(default)]
    counters: CorePacketCounters,
    #[serde(default)]
    paths: Vec<CorePathStatus>,
    #[serde(default)]
    reconnects: u64,
    #[serde(default)]
    path_changes: u64,
    #[serde(default)]
    transport_mode: Option<String>,
}

fn core_policy_generation(status: &CoreRuntimeStatus) -> u64 {
    if status.policy_generation == 0 {
        status.generation
    } else {
        status.policy_generation
    }
}

fn core_data_plane_ready(status: &CoreRuntimeStatus) -> bool {
    status.lifecycle == "active"
        && status.required_route_owners > 0
        && status.ready_route_owners == status.required_route_owners
        && !status.fail_open_required
        && !status.steering_suspended
        && status.last_error_code.is_none()
}

#[derive(Debug, Default, Deserialize)]
struct CorePacketCounters {
    #[serde(default)]
    tun_bytes_received: u64,
    #[serde(default)]
    tun_bytes_sent: u64,
}

#[derive(Debug, Deserialize)]
struct CorePathStatus {
    peer_attachment_id: String,
    candidate_id: Option<String>,
    path_kind: String,
    transport: String,
    connection_epoch: u64,
    rtt_micros: u64,
    rtt_variance_micros: u64,
    rtt_sample_count: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    sent_packets: u64,
    lost_packets: u64,
    congestion_window_bytes: u64,
    path_mtu: u16,
    reconnects: u64,
    path_changes: u64,
    #[serde(default)]
    transport_mode: Option<String>,
    #[serde(default)]
    route_generation: Option<u64>,
    #[serde(default)]
    congestion_state: Option<String>,
    #[serde(default)]
    stream_count: Option<u32>,
    #[serde(default)]
    ready_streams: Option<u32>,
    #[serde(default)]
    probe_misses: Option<u8>,
    #[serde(default)]
    queue_depth: Option<u64>,
    #[serde(default)]
    queue_limit: Option<u64>,
    #[serde(default)]
    last_ack_seq: Option<u64>,
    #[serde(default)]
    streams: Vec<CoreStreamStatus>,
}

#[derive(Debug, Deserialize)]
struct CoreStreamStatus {
    slot: u16,
    stream_id: u64,
    state: String,
    generation: u64,
    tx_packets: u64,
    rx_packets: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    tx_frames: u64,
    rx_frames: u64,
    active_flows: u64,
    queue_depth: u64,
    queue_limit: u64,
    queue_peak: u64,
    #[serde(default)]
    last_ack_seq: Option<u64>,
    #[serde(default)]
    ack_rtt_micros: Option<u64>,
    reset_count: u64,
    decode_errors: u64,
    high_watermark_hits: u64,
    low_watermark_hits: u64,
    blocked_micros: u64,
    send_window_bytes: u64,
    #[serde(default)]
    last_tx_monotonic_ms: Option<u64>,
    #[serde(default)]
    last_rx_monotonic_ms: Option<u64>,
    #[serde(default)]
    last_error_code: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeTelemetrySample {
    schema_version: u8,
    boot_id: Uuid,
    sequence: u64,
    core_pid: u32,
    generation: u64,
    observed_monotonic_ms: u64,
    tun_bytes_received: u64,
    tun_bytes_sent: u64,
    paths: BTreeMap<String, RuntimePathSample>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimePathSample {
    connection_epoch: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    sent_packets: u64,
    lost_packets: u64,
    #[serde(default)]
    streams: BTreeMap<u16, RuntimeStreamSample>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeStreamSample {
    stream_id: u64,
    generation: u64,
    tx_bytes: u64,
    rx_bytes: u64,
}

#[derive(Debug, Default, Serialize, Eq, PartialEq)]
struct DerivedRuntimePerformance {
    rtt_ms: Option<u32>,
    jitter_ms: Option<u32>,
    packet_loss_ppm: Option<u32>,
    rx_bps: Option<u64>,
    tx_bps: Option<u64>,
    reconnects: Option<u64>,
    path_changes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct LocalRuntimePerformance<'a> {
    schema_version: u8,
    observed_at_unix: u64,
    lifecycle: &'a str,
    forwarding_active: bool,
    performance: &'a DerivedRuntimePerformance,
    paths: &'a [RuntimePathTelemetry],
}

#[derive(Debug, Serialize)]
struct ActivationWithdrawalRequest {
    schema_version: u8,
    requested_at_unix: u64,
    active_target: Option<String>,
    candidate_target: Option<String>,
    reason: &'static str,
}

#[derive(Debug, Deserialize)]
struct LocalRuntimeStatus {
    schema_version: u8,
    runtime: LocalRuntimeState,
}

#[derive(Debug, Deserialize)]
struct LocalRuntimeState {
    state: String,
    #[serde(default)]
    last_error_code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RuntimeFailureMarker {
    schema_version: u8,
    generation: u64,
    error_code: String,
}

#[derive(Debug)]
struct VerifiedProductControl {
    site_id: String,
    site_name: Option<String>,
    segment_id: String,
    segment_name: Option<String>,
    peer_site_names: BTreeMap<String, String>,
    discovery: DiscoveredControlReport,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationReadyReceipt {
    schema_version: u8,
    activation_id: String,
    candidate_target: String,
    generation: u64,
    agent_pid: u32,
    state: String,
    error_code: Option<String>,
    #[serde(default)]
    core_proof: Option<ReceiptCoreProof>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptCoreProof {
    pid: u32,
    status_path: PathBuf,
    readiness_token_sha256: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    process_start_ticks: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ActiveActivationProof {
    schema_version: u8,
    activation_id: String,
    candidate_target: String,
    projection_generation: u64,
    delivery_etag: String,
    agent_pid: u32,
    state: String,
    committed_at_unix: u64,
}

#[derive(Debug)]
struct ActivationOutcome {
    receipt: ActivationReadyReceipt,
    descriptor: ActivationDescriptor,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ActivationDescriptor {
    schema_version: u8,
    activation_id: String,
    delivery_etag: String,
    delivery_sha256: String,
    projection_publication_id: Uuid,
    projection_content_hash: String,
    segment_generation: u64,
    projection_generation: u64,
    core_role: String,
    core_config: String,
    netd_declaration: String,
    grant_refresh_after_unix: u64,
    grant_expires_at_unix: u64,
}

#[derive(Debug, Serialize)]
struct ActivationGrantManifest {
    node_pool_id: Uuid,
    grant_id: Uuid,
    grant_sha256: String,
    refresh_after_unix: u64,
    expires_at_unix: u64,
}

#[derive(Debug)]
struct ServerOutboundPeerActivation {
    candidate_id: String,
    tunnel_id: u64,
    transport_config: PathBuf,
}

#[derive(Debug)]
struct ServerCompatibilityGenerationPaths {
    segment_generation: u64,
    segment_snapshot: PathBuf,
    peer_projections: Vec<PathBuf>,
}

#[derive(Debug, Serialize)]
struct NetdDeclaration {
    table_id: u32,
    overlay_router_ipv4: String,
    effective_mtu: u16,
    routes: Vec<NetdRoute>,
    exclusions: Vec<NetdExclusion>,
    firewall: NetdFirewall,
}

#[derive(Debug, Serialize)]
struct NetdRoute {
    prefix: String,
    kind: &'static str,
}

#[derive(Debug, Serialize)]
struct NetdExclusion {
    prefix: String,
    kind: &'static str,
}

#[derive(Debug, Serialize)]
struct NetdFirewall {
    allow_forward: bool,
    clamp_tcp_mss: bool,
    require_ipv4_forwarding: bool,
    manage_rp_filter: bool,
}

pub fn cli_main() {
    let args = Args::parse();
    let upgrade = matches!(args.command, Command::UpgradeOnce | Command::UpgradeLoop);
    let state_dir = args.state_dir.clone();
    if let Err(error) = run(args) {
        if !upgrade {
            let _ = write_local_sync_status(&state_dir, "error", Some(sync_error_code(&error)));
        }
        eprintln!("candy-cloud-sync: {error:#}");
        std::process::exit(1);
    }
}

fn run(args: Args) -> Result<()> {
    match args.command {
        Command::SyncOnce => sync_once(&args),
        Command::UpgradeOnce => upgrade::run(&args).map(|_| ()),
        Command::UpgradeLoop => loop {
            match upgrade::run(&args) {
                Ok(upgrade::UpgradeOutcome::RestartRequired) => return Ok(()),
                Ok(upgrade::UpgradeOutcome::Continue) => {}
                Err(error) => {
                    eprintln!(
                        "event=node_upgrade_poll_failed detail={}",
                        sanitize_log_value(&format!("{error:#}"))
                    );
                }
            }
            std::thread::sleep(Duration::from_secs(60));
        },
        Command::LocalRuntimeState => {
            println!(
                "{}",
                verified_local_runtime_state(&args.state_dir, &args.run_dir)?
            );
            Ok(())
        }
        Command::ProjectLocalRuntimeStatus => {
            println!(
                "{}",
                project_verified_local_runtime_status(&args.state_dir, &args.run_dir)?
            );
            Ok(())
        }
    }
}

fn verified_local_runtime_state(state_dir: &Path, run_dir: &Path) -> Result<&'static str> {
    Ok(verified_local_runtime_snapshot(state_dir, run_dir)?.0)
}

fn read_runtime_failure_code(
    state_dir: &Path,
    status_path: &Path,
    generation: u64,
) -> Result<Option<String>> {
    let name = status_path
        .file_name()
        .context("Core status path has no file name")?
        .to_string_lossy();
    let path = status_path.with_file_name(format!("{name}.error.json"));
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect Runtime failure marker"),
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() == 0
        || metadata.len() > MAX_PROFILE_BYTES
    {
        bail!("Runtime failure marker must be a bounded regular file")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o777 != 0o600 {
            bail!("Runtime failure marker must have mode 0600")
        }
        let owner = fs::symlink_metadata(state_dir).context("inspect SD-WAN state owner")?;
        if metadata.uid() != owner.uid() || metadata.gid() != owner.gid() {
            bail!("Runtime failure marker owner does not match the state owner")
        }
    }
    let marker: RuntimeFailureMarker = read_bounded_json(&path, MAX_PROFILE_BYTES)?;
    if marker.schema_version != 1
        || marker.generation != generation
        || marker.error_code.is_empty()
        || marker.error_code.len() > 80
        || !marker
            .error_code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        bail!("Runtime failure marker is invalid")
    }
    Ok(Some(marker.error_code))
}

type VerifiedLocalRuntimeSnapshot = (
    &'static str,
    Option<CoreRuntimeStatus>,
    Option<String>,
    Option<String>,
);

fn verified_local_runtime_snapshot(
    state_dir: &Path,
    run_dir: &Path,
) -> Result<VerifiedLocalRuntimeSnapshot> {
    let Some((descriptor, _proof)) = read_active_activation(state_dir)? else {
        return if fs::symlink_metadata(state_dir.join("active")).is_ok() {
            Ok((
                "fail-open",
                None,
                None,
                Some("runtime_activation_unavailable".into()),
            ))
        } else {
            Ok(("reconnecting", None, None, None))
        };
    };
    let activation_id = Some(descriptor.activation_id.clone());
    let status_path = run_dir.join(format!("sdwan-{}.status.json", descriptor.activation_id));
    let persisted_error_code = match read_runtime_failure_code(
        state_dir,
        &status_path,
        descriptor.projection_generation,
    ) {
        Ok(error_code) => error_code,
        Err(error) => {
            eprintln!(
                "level=warn event=runtime_failure_marker_ignored reason={}",
                sanitize_log_value(&format!("{error:#}"))
            );
            None
        }
    };
    // The committed proof records the Agent that performed the activation,
    // but that process is intentionally replaced across service restarts.
    // Current Core status below is the runtime liveness authority.
    let status = match fs::symlink_metadata(&status_path) {
        Ok(metadata) if metadata.file_type().is_file() && !metadata.file_type().is_symlink() => {
            read_bounded_json::<CoreRuntimeStatus>(&status_path, MAX_PROFILE_BYTES)
                .context("read activation-specific Core Runtime status")?
        }
        Ok(_) => bail!("activation-specific Core Runtime status must be a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((
                "fail-open",
                None,
                activation_id,
                persisted_error_code.or_else(|| Some("core_status_unavailable".into())),
            ))
        }
        Err(error) => return Err(error).context("inspect activation-specific Core Runtime status"),
    };
    if core_policy_generation(&status) != descriptor.projection_generation
        || !valid_core_status_metadata(&status)?
    {
        return Ok((
            "fail-open",
            None,
            activation_id,
            persisted_error_code.or_else(|| Some("core_status_invalid".into())),
        ));
    }
    if !process_is_alive_and_owned_by_state(status.pid, state_dir)? {
        let error_code = status
            .last_error_code
            .clone()
            .or(persisted_error_code)
            .or_else(|| Some("core_exit".into()));
        return Ok(("fail-open", None, activation_id, error_code));
    }
    if status.fail_open_required
        || status.last_error_code.is_some()
        || matches!(
            status.lifecycle.as_str(),
            "failed" | "stopping" | "stopped" | "degraded"
        )
    {
        let error_code = status
            .last_error_code
            .clone()
            .or(persisted_error_code)
            .or_else(|| Some("core_runtime_failed".into()));
        return Ok(("fail-open", Some(status), activation_id, error_code));
    }
    if status.steering_suspended {
        return Ok(("reconnecting", Some(status), activation_id, None));
    }
    if status.lifecycle == "active" {
        if core_data_plane_ready(&status) {
            return Ok(("running", Some(status), activation_id, None));
        }
        return Ok((
            "fail-open",
            Some(status),
            activation_id,
            Some("core_route_readiness_lost".into()),
        ));
    }
    if status.lifecycle == "starting" {
        return Ok(("reconnecting", Some(status), activation_id, None));
    }
    Ok((
        "fail-open",
        Some(status),
        activation_id,
        Some("core_runtime_failed".into()),
    ))
}

fn project_verified_local_runtime_status(state_dir: &Path, run_dir: &Path) -> Result<&'static str> {
    let (state, core_status, activation_id, error_code) =
        verified_local_runtime_snapshot(state_dir, run_dir)?;
    let durable_path = state_dir.join("status-v1.json");
    let mut document: serde_json::Value = read_bounded_json(&durable_path, MAX_PROFILE_BYTES)
        .context("read product Runtime status")?;
    if document
        .get("schema_version")
        .and_then(|value| value.as_u64())
        != Some(1)
    {
        bail!("product Runtime status has an unsupported schema")
    }
    let runtime = document
        .get_mut("runtime")
        .and_then(|value| value.as_object_mut())
        .context("product Runtime status is missing its Runtime object")?;
    runtime.insert("state".into(), serde_json::Value::String(state.into()));
    runtime.insert("updated_at".into(), serde_json::Value::from(unix_now()?));
    runtime.insert(
        "last_error".into(),
        serde_json::Value::String(error_code.clone().unwrap_or_default()),
    );
    runtime.insert(
        "last_error_code".into(),
        error_code.map_or(serde_json::Value::Null, serde_json::Value::String),
    );
    clear_product_network_status(&mut document)?;
    match read_active_product_control(state_dir, activation_id.as_deref()) {
        Ok(Some(control)) => {
            let projection = project_product_network_status(
                &mut document,
                state,
                &control,
                core_status.as_ref(),
            );
            if let Err(error) = projection {
                clear_product_network_status(&mut document)?;
                eprintln!(
                    "level=warn event=product_status_projection_omitted reason={}",
                    sanitize_log_value(&format!("{error:#}"))
                );
            }
        }
        Ok(None) => {}
        Err(error) => eprintln!(
            "level=warn event=product_status_projection_omitted reason={}",
            sanitize_log_value(&format!("{error:#}"))
        ),
    }
    atomic_json(&durable_path, &document, 0o600)?;
    atomic_public_json(&run_dir.join("sdwan-status.json"), &document, 0o644)?;
    Ok(state)
}

fn clear_product_network_status(document: &mut serde_json::Value) -> Result<()> {
    let object = document
        .as_object_mut()
        .context("product Runtime status must be a JSON object")?;
    object.insert("site".into(), serde_json::Value::Null);
    object.insert("segment".into(), serde_json::Value::Null);
    object.insert(
        "tun".into(),
        serde_json::json!({"state": "unavailable", "full_duplex": null}),
    );
    object.insert("peers".into(), serde_json::json!([]));
    object.insert("path".into(), serde_json::Value::Null);
    object.insert(
        "egress".into(),
        serde_json::json!({"local": null, "remote": null}),
    );
    object.insert("policies".into(), serde_json::json!([]));
    object.insert("dns".into(), serde_json::json!({"state": "unavailable"}));
    Ok(())
}

fn read_active_product_control(
    state_dir: &Path,
    expected_activation_id: Option<&str>,
) -> Result<Option<VerifiedProductControl>> {
    let Some((descriptor, _)) = read_active_activation(state_dir)? else {
        return Ok(None);
    };
    if expected_activation_id.is_some_and(|expected| expected != descriptor.activation_id) {
        bail!("active product configuration changed during status projection")
    }
    let identity: DeviceIdentity = read_bounded_json(
        &state_dir.join("identity/device-identity-v1.json"),
        MAX_PROFILE_BYTES,
    )
    .context("read active product identity")?;
    validate_identity(&identity)?;

    let generation = state_dir
        .join("generations")
        .join(&descriptor.delivery_sha256);
    let metadata = fs::symlink_metadata(&generation)
        .context("inspect active product configuration generation")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("active product configuration generation must be a real directory")
    }
    let manifest_bytes = read_bounded(
        &generation.join("configuration-v1.json"),
        MAX_CONFIGURATION_BYTES,
    )?;
    let configuration: RuntimeConfiguration = serde_json::from_slice(&manifest_bytes)
        .context("parse active product configuration manifest")?;
    validate_configuration(&configuration, &identity)?;
    let segment = decode_envelope(&configuration.segment_snapshot, "active segment snapshot")?;
    let projection = decode_envelope(&configuration.site_projection, "active Site projection")?;
    let peers = decode_peer_projections(&configuration.peer_projection_catalog)?;
    let compatibility = decode_compatibility_generations(&configuration.compatibility_generations)?;
    let objects_hash = configuration_objects_digest(
        &segment,
        &projection,
        &configuration.peer_projection_catalog,
        &peers,
        &configuration.compatibility_generations,
        &compatibility,
    );
    let delivery_digest = configuration_delivery_digest(&configuration, &objects_hash)?;
    if delivery_digest != descriptor.delivery_sha256
        || descriptor.delivery_etag != format!("\"sha256-{delivery_digest}\"")
        || configuration.projection_publication_id != descriptor.projection_publication_id
        || configuration.projection_content_hash != descriptor.projection_content_hash
        || configuration.segment_generation != descriptor.segment_generation
        || configuration.projection_generation != descriptor.projection_generation
    {
        bail!("active product configuration is not bound to the committed activation")
    }
    let activation = state_dir
        .join("activations")
        .join(&descriptor.activation_id);
    if read_bounded(
        &activation.join("segment.snapshot"),
        MAX_ROUTE_ENVELOPE_BYTES as u64,
    )? != segment
        || read_bounded(
            &activation.join("site.projection"),
            MAX_ROUTE_ENVELOPE_BYTES as u64,
        )? != projection
    {
        bail!("active Core inputs do not match the verified product configuration")
    }
    verify_active_peer_projections(&activation, &configuration.peer_projection_catalog, &peers)?;
    if descriptor.core_role == "server" {
        verify_compatibility_directories(
            &activation,
            &configuration.compatibility_generations,
            &compatibility,
        )
        .context("verify active Core compatibility inputs")?;
    }
    let discovery: DiscoveredControlReport =
        read_bounded_json(&generation.join("discovery-v1.json"), 1024 * 1024)
            .context("read verified Core discovery report")?;
    validate_discovered_control(&discovery, &configuration, &identity)?;
    let site_id = canonical_uuid_hex(&discovery.site_id)?;
    let segment_id = canonical_uuid_hex(&discovery.segment_id)?;
    let (site_name, segment_name, peer_site_names) = match read_bounded_json::<RuntimeProfile>(
        &state_dir.join("profile-v1.json"),
        MAX_PROFILE_BYTES,
    ) {
        Ok(profile)
            if validate_runtime_profile(&profile, &identity).is_ok()
                && profile
                    .site_id
                    .map(|value| value.hyphenated().to_string())
                    .as_deref()
                    == Some(site_id.as_str())
                && profile
                    .segment_id
                    .map(|value| value.hyphenated().to_string())
                    .as_deref()
                    == Some(segment_id.as_str()) =>
        {
            let names = profile
                .peer_sites
                .into_iter()
                .map(|peer| (peer.site_id.hyphenated().to_string(), peer.site_name))
                .collect();
            (profile.site_name, profile.segment_name, names)
        }
        Ok(_) => {
            eprintln!("level=warn event=runtime_profile_ignored reason=profile_scope_mismatch");
            (None, None, BTreeMap::new())
        }
        Err(error) => {
            eprintln!(
                "level=warn event=runtime_profile_ignored reason={}",
                sanitize_log_value(&format!("{error:#}"))
            );
            (None, None, BTreeMap::new())
        }
    };
    Ok(Some(VerifiedProductControl {
        site_id,
        site_name,
        segment_id,
        segment_name,
        peer_site_names,
        discovery,
    }))
}

fn verify_active_peer_projections(
    activation: &Path,
    catalog: &[RuntimePeerProjection],
    decoded: &[Vec<u8>],
) -> Result<()> {
    if catalog.len() != decoded.len() {
        bail!("active Core Peer catalog and decoded input counts disagree")
    }
    let active_peers = activation.join("peer-projections");
    for (entry, envelope) in catalog.iter().zip(decoded) {
        let path = active_peers.join(format!(
            "{}-{}.projection",
            entry.projection_id.simple(),
            entry.projection_generation
        ));
        if read_bounded(&path, MAX_ROUTE_ENVELOPE_BYTES as u64)? != *envelope {
            bail!("active Core Peer input does not match the verified product configuration")
        }
    }
    Ok(())
}

fn project_product_network_status(
    document: &mut serde_json::Value,
    runtime_state: &str,
    control: &VerifiedProductControl,
    core_status: Option<&CoreRuntimeStatus>,
) -> Result<()> {
    let object = document
        .as_object_mut()
        .context("product Runtime status must be a JSON object")?;
    object.insert(
        "site".into(),
        serde_json::json!({"id": control.site_id, "name": control.site_name}),
    );
    object.insert(
        "segment".into(),
        serde_json::json!({"id": control.segment_id, "name": control.segment_name}),
    );

    let fully_ready = runtime_state == "running" && core_status.is_some_and(core_data_plane_ready);
    let projected_state = if fully_ready {
        "running"
    } else if runtime_state == "running" {
        "fail-open"
    } else {
        runtime_state
    };
    object.insert(
        "tun".into(),
        serde_json::json!({
            "state": projected_state,
            "full_duplex": fully_ready
        }),
    );

    let mut peer_sites = BTreeMap::<String, Option<String>>::new();
    let mut candidate_kinds = BTreeMap::<String, (String, Option<String>)>::new();
    for candidate in &control.discovery.outbound_candidates {
        let attachment = canonical_uuid_hex(&candidate.peer_attachment_id)?;
        let site = canonical_uuid_hex(&candidate.peer_site_id)?;
        peer_sites.insert(attachment.clone(), Some(site));
        candidate_kinds.insert(
            canonical_uuid_hex(&candidate.candidate_id)?,
            (attachment, Some(candidate.kind.clone())),
        );
    }
    for inbound in &control.discovery.inbound_expected {
        let attachment = canonical_uuid_hex(&inbound.peer_attachment_id)?;
        peer_sites.entry(attachment.clone()).or_insert(None);
        candidate_kinds
            .entry(canonical_uuid_hex(&inbound.candidate_id)?)
            .or_insert((attachment, None));
    }

    let mut active_paths = BTreeMap::<String, (&CorePathStatus, String)>::new();
    if let Some(status) = core_status.filter(|status| status.schema_version >= 2) {
        for path in &status.paths {
            let attachment = canonical_uuid_hex(&path.peer_attachment_id)?;
            if let Some(candidate_id) = path.candidate_id.as_deref() {
                let candidate_id = canonical_uuid_hex(candidate_id)?;
                let Some((candidate_attachment, candidate_kind)) =
                    candidate_kinds.get(&candidate_id)
                else {
                    bail!("active Core path is absent from verified control discovery")
                };
                if candidate_attachment != &attachment
                    || candidate_kind
                        .as_deref()
                        .is_some_and(|kind| kind != path.path_kind)
                {
                    bail!("active Core path does not match verified control discovery")
                }
            } else if !peer_sites.contains_key(&attachment) {
                bail!("active Core path peer is absent from verified control discovery")
            }
            active_paths.insert(attachment, (path, path.path_kind.clone()));
        }
    }

    let peers = peer_sites
        .iter()
        .map(|(attachment_id, site_id)| {
            let path = active_paths.get(attachment_id);
            let name = site_id
                .as_ref()
                .and_then(|site_id| control.peer_site_names.get(site_id));
            serde_json::json!({
                "id": attachment_id,
                "name": name,
                "attachment_id": attachment_id,
                "state": if fully_ready && path.is_some() { "running" } else { "unavailable" },
                "path": path.map(|(_, kind)| serde_json::json!({
                    "kind": kind,
                    "state": if fully_ready { "running" } else { projected_state }
                }))
            })
        })
        .collect::<Vec<_>>();
    object.insert("peers".into(), serde_json::Value::Array(peers));

    let remote_egress_routes = control
        .discovery
        .netd
        .remote_routes
        .iter()
        .filter(|route| route.kind == "remote-egress")
        .collect::<Vec<_>>();
    let mut effective_routes = remote_egress_routes
        .iter()
        .map(|route| {
            let mut owners = route
                .owner_attachment_ids
                .iter()
                .map(|owner| canonical_uuid_hex(owner))
                .collect::<Result<Vec<_>>>()?;
            owners.sort_unstable();
            owners.dedup();
            Ok((route.destination.clone(), owners))
        })
        .collect::<Result<Vec<_>>>()?;
    let default_slices = ["0.0.0.0/1", "128.0.0.0/1"];
    if effective_routes.len() == 2
        && default_slices
            .iter()
            .all(|destination| effective_routes.iter().any(|route| route.0 == *destination))
        && effective_routes[0].1 == effective_routes[1].1
    {
        effective_routes = vec![("0.0.0.0/0".into(), effective_routes[0].1.clone())];
    }
    let policies = effective_routes
        .iter()
        .map(|(destination, owners)| {
            let owner = (owners.len() == 1).then(|| owners[0].clone());
            let owner_name = owner
                .as_ref()
                .and_then(|attachment| peer_sites.get(attachment))
                .and_then(Option::as_ref)
                .and_then(|site_id| control.peer_site_names.get(site_id));
            serde_json::json!({
                "source": "cloud",
                "destination": destination,
                "action": "remote-egress",
                "egress": {"id": owner, "name": owner_name},
                "state": if fully_ready { "applied" } else { "inactive" }
            })
        })
        .collect::<Vec<_>>();
    object.insert(
        "policies".into(),
        serde_json::Value::Array(policies.clone()),
    );
    let remote_egress = if remote_egress_routes.is_empty() {
        serde_json::Value::Null
    } else {
        let mut owners = remote_egress_routes
            .iter()
            .flat_map(|route| route.owner_attachment_ids.iter())
            .map(|owner| canonical_uuid_hex(owner))
            .collect::<Result<Vec<_>>>()?;
        owners.sort_unstable();
        owners.dedup();
        let owner = (owners.len() == 1).then(|| owners[0].clone());
        let owner_name = owner
            .as_ref()
            .and_then(|attachment| peer_sites.get(attachment))
            .and_then(Option::as_ref)
            .and_then(|site_id| control.peer_site_names.get(site_id));
        serde_json::json!({
            "id": owner,
            "name": owner_name,
            "state": if fully_ready { "running" } else { projected_state },
            "route_count": policies.len(),
            "peer_count": owners.len()
        })
    };
    object.insert(
        "egress".into(),
        serde_json::json!({"local": null, "remote": remote_egress}),
    );

    let mut path_kinds = active_paths
        .values()
        .map(|(_, kind)| kind.as_str())
        .collect::<Vec<_>>();
    path_kinds.sort_unstable();
    path_kinds.dedup();
    if path_kinds.len() == 1 {
        object.insert(
            "path".into(),
            serde_json::json!({
                "kind": path_kinds[0],
                "state": if fully_ready { "running" } else { projected_state }
            }),
        );
    }
    Ok(())
}

fn sync_once(args: &Args) -> Result<()> {
    let public_endpoint = std::env::var_os(PUBLIC_ENDPOINT_ENV);
    sync_once_with_public_endpoint_env(args, public_endpoint.as_deref())
}

fn refresh_runtime_profile(
    state_dir: &Path,
    client: &SyncClient,
    cloud: &Url,
    identity: &DeviceIdentity,
) -> Result<()> {
    let response = client
        .send(client.get(endpoint(cloud, "auth/v1/runtime/profile")?))
        .context("request Runtime profile")?;
    if response.status() != StatusCode::OK {
        bail!(
            "Cloud Runtime profile request failed with HTTP {}",
            response.status()
        )
    }
    require_content_type(&response, "application/json")?;
    let profile: RuntimeProfile =
        serde_json::from_slice(&bounded_response(response, MAX_PROFILE_BYTES)?)
            .context("parse Runtime profile")?;
    validate_runtime_profile(&profile, identity)?;
    atomic_json(&state_dir.join("profile-v1.json"), &profile, 0o600)
        .context("publish Runtime profile")
}

fn sync_once_with_public_endpoint_env(args: &Args, public_endpoint: Option<&OsStr>) -> Result<()> {
    checkpoint(args.invocation_control.as_ref())?;
    ensure_private_state_root(&args.state_dir)?;
    if let Err(error) = maybe_renew_device_certificate(args) {
        eprintln!(
            "level=warn event=device_certificate_renewal result=failed error_code=certificate_renewal_failed detail={}",
            sanitize_log_value(&format!("{error:#}"))
        );
    }
    let public_endpoints = effective_public_endpoints(args, public_endpoint)?;
    if args.server_config.is_some() && public_endpoints.is_empty() {
        write_local_sync_status(
            &args.state_dir,
            "waiting_for_public_endpoint",
            Some("public_endpoint_required"),
        )?;
        eprintln!(
            "level=warn event=cloud_sync_waiting state=waiting_for_public_endpoint error_code=public_endpoint_required reason=server_public_endpoint_missing"
        );
        println!(
            "{}",
            serde_json::to_string(&SyncResult {
                schema_version: 1,
                state: "waiting_for_public_endpoint",
                network_ready: false,
                configuration_changed: false,
                etag: None,
            })?
        );
        return Ok(());
    }
    sync_once_with_retry(args, &public_endpoints, true)
}

fn maybe_renew_device_certificate(args: &Args) -> Result<bool> {
    let identity_dir = args
        .identity_dir
        .clone()
        .unwrap_or_else(|| args.state_dir.join("identity"));
    let identity_path = identity_dir.join("device-identity-v1.json");
    let identity: DeviceIdentity = read_bounded_json(&identity_path, MAX_PROFILE_BYTES)
        .context("read device identity for certificate renewal")?;
    validate_identity(&identity)?;
    let state_path = identity_dir.join("certificate-renewal-v1.json");
    if !certificate_renewal_due(&identity.not_after, Utc::now())? {
        // The identity document is written last during certificate install. If
        // it already carries an expiry outside the renewal window, a leftover
        // transaction can only be from a crash after that commit marker.
        remove_certificate_renewal_state(&state_path, &identity_dir)?;
        return Ok(false);
    }

    let now = unix_now()?;
    let mut state = match read_bounded_json::<CertificateRenewalState>(&state_path, 16 * 1024) {
        Ok(state) => state,
        Err(_) if !state_path.exists() => CertificateRenewalState {
            schema_version: 1,
            request_id: Uuid::new_v4(),
            failures: 0,
            next_attempt_at_unix: 0,
        },
        Err(error) => return Err(error).context("read certificate renewal state"),
    };
    if state.schema_version != 1 || state.request_id.is_nil() {
        bail!("invalid certificate renewal state")
    }
    if now < state.next_attempt_at_unix {
        return Ok(false);
    }
    atomic_json(&state_path, &state, 0o600)?;

    let renewal = renew_device_certificate(args, &identity_dir, &identity, state.request_id);
    match renewal {
        Ok(response) => {
            let replayed = response.replayed;
            let renewed_not_after = response.not_after.clone();
            install_renewed_device_identity(&identity_dir, &identity, response)?;
            remove_certificate_renewal_state(&state_path, &identity_dir)?;
            eprintln!(
                "level=info event=device_certificate_renewal result=succeeded replayed={} expires_at={}",
                replayed,
                sanitize_log_value(&renewed_not_after)
            );
            Ok(true)
        }
        Err(error) => {
            state.failures = state.failures.saturating_add(1);
            let delay = certificate_renewal_backoff(state.failures);
            state.next_attempt_at_unix = now.saturating_add(delay);
            atomic_json(&state_path, &state, 0o600)?;
            Err(error).context(format!(
                "certificate renewal attempt failed; retry in {delay} seconds"
            ))
        }
    }
}

fn remove_certificate_renewal_state(state_path: &Path, identity_dir: &Path) -> Result<()> {
    match fs::remove_file(state_path) {
        Ok(()) => File::open(identity_dir)
            .and_then(|directory| directory.sync_all())
            .context("sync certificate renewal completion"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("remove certificate renewal state"),
    }
}

fn certificate_renewal_due(not_after: &str, now: DateTime<Utc>) -> Result<bool> {
    let expires_at = DateTime::parse_from_rfc3339(not_after)
        .context("parse device certificate expiry")?
        .with_timezone(&Utc);
    Ok(expires_at.signed_duration_since(now).num_seconds() <= CERTIFICATE_RENEWAL_WINDOW_SECONDS)
}

fn certificate_renewal_backoff(failures: u32) -> u64 {
    let exponent = failures.saturating_sub(1).min(12);
    30_u64
        .saturating_mul(1_u64 << exponent)
        .min(CERTIFICATE_RENEWAL_MAX_BACKOFF_SECONDS)
}

fn renew_device_certificate(
    args: &Args,
    identity_dir: &Path,
    identity: &DeviceIdentity,
    request_id: Uuid,
) -> Result<CertificateRenewalResponse> {
    let cloud = validate_cloud(&identity.cloud_address)?;
    checkpoint(args.invocation_control.as_ref())?;
    let cloud_endpoints = resolve_cloud_endpoints(&args.state_dir, &cloud)?;
    checkpoint(args.invocation_control.as_ref())?;
    let mut client = build_client(
        identity_dir,
        args.ca_certificate.as_deref(),
        &cloud,
        &cloud_endpoints,
    )?;
    client.control = args.invocation_control.clone();
    let response = client
        .send(
            client
                .post(endpoint(&cloud, "auth/v1/device-certificates/renew")?)
                .json(&CertificateRenewalRequest {
                    request_id: request_id.to_string(),
                }),
        )
        .context("request device certificate renewal")?;
    if response.status() != StatusCode::OK {
        let status = response.status();
        let error_code = bounded_response(response, 4096)
            .ok()
            .map(|body| String::from_utf8_lossy(&body).trim().to_owned())
            .filter(|body| !body.is_empty())
            .unwrap_or_else(|| "certificate_renewal_http_error".into());
        bail!(
            "Cloud device certificate renewal failed with HTTP {status}: {}",
            sanitize_log_value(&error_code)
        )
    }
    require_content_type(&response, "application/json")?;
    serde_json::from_slice(&bounded_response(response, MAX_PROFILE_BYTES)?)
        .context("parse device certificate renewal response")
}

fn install_renewed_device_identity(
    identity_dir: &Path,
    current: &DeviceIdentity,
    response: CertificateRenewalResponse,
) -> Result<()> {
    let old_expiry = DateTime::parse_from_rfc3339(&current.not_after)
        .context("parse current device certificate expiry")?;
    let new_expiry = DateTime::parse_from_rfc3339(&response.not_after)
        .context("parse renewed device certificate expiry")?;
    if new_expiry <= old_expiry || new_expiry <= Utc::now() {
        bail!("renewed device certificate did not extend the validity window")
    }
    validate_pem_chain(&response.certificate_chain_pem)?;
    let certificate_der = STANDARD
        .decode(&response.certificate_der)
        .context("decode renewed device certificate DER")?;
    let operational_key_pem = read_bounded(&identity_dir.join("operational-key.pem"), 64 * 1024)?;
    let operational_key_text = std::str::from_utf8(&operational_key_pem)
        .context("operational private key PEM is not UTF-8")?;
    let operational_key = SigningKey::from_pkcs8_pem(operational_key_text)
        .context("decode operational private key for certificate renewal")?;
    validate_device_certificate(
        &certificate_der,
        &operational_key.verifying_key().to_bytes(),
        current.device_id,
        current.device_key_id,
        new_expiry.timestamp(),
    )?;

    let leaf_pem = pem_certificate(&certificate_der);
    let mut mtls_identity = Vec::new();
    mtls_identity.extend_from_slice(leaf_pem.as_bytes());
    mtls_identity.extend_from_slice(response.certificate_chain_pem.as_bytes());
    if !response.certificate_chain_pem.ends_with('\n') {
        mtls_identity.push(b'\n');
    }
    mtls_identity.extend_from_slice(&operational_key_pem);
    let renewed_identity = DeviceIdentity {
        not_after: response.not_after,
        ..current.clone()
    };

    let renewed_identity = serde_json::to_vec(&renewed_identity)?;
    replace_identity_bundle(
        identity_dir,
        &[
            ("device-cert.der", certificate_der.as_slice()),
            ("device-cert.pem", leaf_pem.as_bytes()),
            (
                "device-chain.pem",
                response.certificate_chain_pem.as_bytes(),
            ),
            ("device-mtls.pem", mtls_identity.as_slice()),
            // The identity document is the transaction commit marker.
            ("device-identity-v1.json", renewed_identity.as_slice()),
        ],
    )?;
    Ok(())
}

fn replace_identity_bundle(identity_dir: &Path, replacements: &[(&str, &[u8])]) -> Result<()> {
    let mut previous = Vec::with_capacity(replacements.len());
    for (name, _) in replacements {
        let path = identity_dir.join(name);
        previous.push((path.clone(), read_bounded(&path, 1024 * 1024)?));
    }
    for (index, (name, bytes)) in replacements.iter().enumerate() {
        if let Err(error) = atomic_bytes(&identity_dir.join(name), bytes, 0o600) {
            let mut rollback_error = None;
            for (path, contents) in previous.iter().take(index).rev() {
                if let Err(error) = atomic_bytes(path, contents, 0o600) {
                    rollback_error = Some(error);
                }
            }
            if let Some(rollback_error) = rollback_error {
                return Err(error).context(format!(
                    "replace device identity bundle; rollback also failed: {rollback_error:#}"
                ));
            }
            return Err(error).context("replace device identity bundle; old identity restored");
        }
    }
    Ok(())
}

fn validate_pem_chain(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_PROFILE_BYTES as usize
        || !value.contains("-----BEGIN CERTIFICATE-----")
        || !value.contains("-----END CERTIFICATE-----")
    {
        bail!("Cloud returned an invalid device certificate chain")
    }
    Ok(())
}

fn validate_device_certificate(
    der: &[u8],
    operational_public_key: &[u8; 32],
    device_id: Uuid,
    device_key_id: Uuid,
    expected_not_after_unix: i64,
) -> Result<()> {
    let (remaining, certificate) =
        parse_x509_certificate(der).context("parse renewed device certificate")?;
    if !remaining.is_empty()
        || certificate.public_key().subject_public_key.data.as_ref() != operational_public_key
        || !certificate.validity().is_valid()
        || certificate.validity().not_after.timestamp() != expected_not_after_unix
    {
        bail!("renewed device certificate is invalid or not bound to its key and expiry metadata")
    }
    let san = certificate
        .subject_alternative_name()
        .context("read renewed device certificate SAN")?
        .context("renewed device certificate has no SAN")?;
    let mut has_device = false;
    let mut has_key = false;
    for name in &san.value.general_names {
        if let GeneralName::URI(uri) = name {
            has_device |= *uri == format!("candy:device:{device_id}");
            has_key |= *uri == format!("candy:device-key:{device_key_id}");
        }
    }
    if !has_device || !has_key {
        bail!("renewed device certificate identity does not match local identity")
    }
    Ok(())
}

fn pem_certificate(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 is UTF-8"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn effective_public_endpoints(
    args: &Args,
    public_endpoint: Option<&OsStr>,
) -> Result<Vec<SocketAddr>> {
    if !args.public_endpoints.is_empty() {
        validate_public_endpoints(&args.public_endpoints, "explicit --public-endpoint")?;
        return Ok(args.public_endpoints.clone());
    }
    if args.server_config.is_none() {
        return Ok(Vec::new());
    }
    let Some(public_endpoint) = public_endpoint else {
        return Ok(Vec::new());
    };
    let public_endpoint = public_endpoint
        .to_str()
        .context("CANDY_PUBLIC_ENDPOINT must be valid UTF-8")?;
    let endpoint = public_endpoint.parse::<SocketAddr>().context(
        "CANDY_PUBLIC_ENDPOINT must contain exactly one IP:PORT endpoint (IPv6 addresses require brackets)",
    )?;
    validate_public_endpoints(&[endpoint], "CANDY_PUBLIC_ENDPOINT")?;
    Ok(vec![endpoint])
}

fn validate_public_endpoints(endpoints: &[SocketAddr], source: &str) -> Result<()> {
    for endpoint in endpoints {
        if endpoint.port() == 0 || endpoint.ip().is_unspecified() {
            bail!("{source} must contain a concrete IP address and a non-zero port")
        }
    }
    Ok(())
}

fn activation_required(
    server_mode: bool,
    configuration: &RuntimeConfiguration,
    discovery: &DiscoveredControlReport,
) -> bool {
    if server_mode {
        !configuration.peer_projection_catalog.is_empty()
            || !discovery.inbound_expected.is_empty()
            || !discovery.outbound_candidates.is_empty()
    } else {
        !discovery.outbound_candidates.is_empty()
    }
}

fn sync_once_with_retry(
    args: &Args,
    public_endpoints: &[SocketAddr],
    allow_unconditional_retry: bool,
) -> Result<()> {
    ensure_private_state_root(&args.state_dir)?;
    let withdrawn_proxy_leases =
        proxy_grant::activation::reconcile_all_leases(&args.state_dir, unix_now()?)?;
    if withdrawn_proxy_leases != 0 {
        eprintln!("level=info event=proxy_grant_leases_withdrawn count={withdrawn_proxy_leases}");
    }
    let identity_dir = args
        .identity_dir
        .clone()
        .unwrap_or_else(|| args.state_dir.join("identity"));
    let identity: DeviceIdentity = read_bounded_json(
        &identity_dir.join("device-identity-v1.json"),
        MAX_PROFILE_BYTES,
    )?;
    validate_identity(&identity)?;
    let cloud = validate_cloud(&identity.cloud_address)?;
    checkpoint(args.invocation_control.as_ref())?;
    let cloud_endpoints = resolve_cloud_endpoints(&args.state_dir, &cloud)?;
    checkpoint(args.invocation_control.as_ref())?;
    let mut client = build_client(
        &identity_dir,
        args.ca_certificate.as_deref(),
        &cloud,
        &cloud_endpoints,
    )?;
    client.control = args.invocation_control.clone();
    if let Err(error) = refresh_runtime_profile(&args.state_dir, &client, &cloud, &identity) {
        eprintln!(
            "level=warn event=runtime_profile_refresh_failed error={}",
            sanitize_log_value(&format!("{error:#}"))
        );
    }
    reconcile_transport_identity(args, public_endpoints, &client, &cloud, &identity)?;

    let state_path = args.state_dir.join("sync-state-v1.json");
    let mut state: SyncState = if state_path.exists() {
        read_bounded_json(&state_path, MAX_PROFILE_BYTES)?
    } else {
        SyncState {
            schema_version: 1,
            ..SyncState::default()
        }
    };
    if state.schema_version != 1 {
        bail!("unsupported Cloud synchronization state schema")
    }
    // Force a fresh publication after the auth-boundary migration, even when
    // Cloud's signed policy/ETag is unchanged. Immutable v2 activations may
    // still contain standalone users and must not be silently reused.
    let server_configuration_sha256 = server_configuration_digest(args)?;
    if args.server_config.is_some()
        && (state.server_activation_revision != 4
            || state.server_configuration_sha256 != server_configuration_sha256)
    {
        state.etag = None;
        state.configuration_sha256 = None;
    }

    // The agent is the only component allowed to publish a committed receipt.
    // Promote that exact immutable candidate before making any Cloud status
    // assertion. If the receipt is absent, the normal configuration request
    // below remains responsible for obtaining or renewing a candidate.
    if state.activation_required {
        let activation = match read_activation_ready_receipt(&args.state_dir)? {
            Some(activation) => Some(activation),
            // The agent removes activation-ready after this path has been
            // consumed. Keep reconciling from the durable active proof so a
            // transient Cloud response cannot leave configuration status
            // permanently stuck on the previous generation.
            None => read_committed_activation_outcome(&args.state_dir)?,
        };
        if let Some(activation) = activation {
            if state.etag.as_deref() == Some(activation.descriptor.delivery_etag.as_str()) {
                match activation.receipt.state.as_str() {
                    "committed" => {
                        // The receipt is authoritative local evidence that the
                        // agent and netd transaction committed. Refresh the
                        // proof before reporting Cloud status: Cloud may return
                        // 409 when this generation is already ACTIVE, but the
                        // replacement agent PID must still become authoritative.
                        if read_activation_ready_receipt(&args.state_dir)?.is_some() {
                            promote_committed_activation(&args.state_dir, &activation)?;
                        }
                        report_activation_status(&client, &cloud, &activation, "active", None)?;
                        state.activation_rejected_etag = None;
                        state.activation_rejected_at_unix = None;
                    }
                    "rejected" => {
                        if report_activation_status(
                            &client,
                            &cloud,
                            &activation,
                            "rejected",
                            activation.receipt.error_code.as_deref(),
                        )? {
                            remove_candidate_if_matches(&args.state_dir, &activation)?;
                            state.activation_rejected_etag =
                                Some(activation.descriptor.delivery_etag.clone());
                            state.activation_rejected_at_unix = Some(unix_now()?);
                        }
                    }
                    _ => unreachable!("validated activation receipt state"),
                }
                clear_activation_ready_receipt(&args.state_dir)?;
                atomic_json(&state_path, &state, 0o600)?;
            }
        }
    }

    let mut request = client
        .get(endpoint(&cloud, "auth/v1/runtime/configuration")?)
        .header("prefer", "wait=20");
    if let Some(etag) = state.etag.as_deref() {
        validate_etag(etag)?;
        request = request.header(IF_NONE_MATCH, etag);
    }
    let response = client
        .send(request)
        .context("request Runtime configuration")?;
    match response.status() {
        StatusCode::NO_CONTENT => {
            request_local_activation_withdrawal(&args.state_dir)?;
            state.etag = None;
            state.configuration_sha256 = None;
            state.activation_phase = None;
            state.activation_required = false;
            state.activation_rejected_etag = None;
            state.activation_rejected_at_unix = None;
            atomic_json(&state_path, &state, 0o600)?;
            write_local_sync_status(&args.state_dir, "waiting_for_network_configuration", None)?;
            println!(
                "{}",
                serde_json::to_string(&SyncResult {
                    schema_version: 1,
                    state: "waiting_for_network_configuration",
                    network_ready: false,
                    configuration_changed: false,
                    etag: state.etag.as_deref(),
                })?
            );
        }
        StatusCode::NOT_MODIFIED => {
            let etag = required_etag(&response)?;
            if state.etag.as_deref() != Some(etag.as_str()) {
                bail!("Cloud returned 304 with an unexpected ETag")
            }
            if state.activation_required
                && state.activation_rejected_etag.as_deref() != Some(etag.as_str())
                && (!candidate_matches_delivery(&args.state_dir, &etag)?
                    || candidate_grant_refresh_due(&args.state_dir)?)
            {
                if !allow_unconditional_retry {
                    bail!("Cloud returned 304 but the local activation needs revalidation")
                }
                state.etag = None;
                state.configuration_sha256 = None;
                atomic_json(&state_path, &state, 0o600)?;
                write_local_sync_status(
                    &args.state_dir,
                    "configuration_revalidation_required",
                    None,
                )?;
                return sync_once_with_retry(args, public_endpoints, false);
            }
            let activation_rejected =
                state.activation_rejected_etag.as_deref() == Some(etag.as_str());
            if activation_rejected {
                let now = unix_now()?;
                let rejected_at = state.activation_rejected_at_unix.get_or_insert(now);
                if now.saturating_sub(*rejected_at) >= ACTIVATION_REVALIDATION_SECONDS
                    && allow_unconditional_retry
                {
                    state.etag = None;
                    state.configuration_sha256 = None;
                    state.activation_rejected_etag = None;
                    state.activation_rejected_at_unix = None;
                    atomic_json(&state_path, &state, 0o600)?;
                    write_local_sync_status(
                        &args.state_dir,
                        "configuration_revalidation_required",
                        None,
                    )?;
                    return sync_once_with_retry(args, public_endpoints, false);
                }
                atomic_json(&state_path, &state, 0o600)?;
            }
            if !activation_rejected {
                // A 304 means the local configuration is still current. Keep
                // Cloud's status row fresh as well; otherwise a status row
                // left in REJECTED remains visible forever after recovery.
                if let (Some(projection_publication_id), Some(projection_content_hash)) = (
                    state.projection_publication_id,
                    state.projection_content_hash.as_deref(),
                ) {
                    let reported_state = match state.activation_phase.as_deref() {
                        Some("prepare") => "prepared",
                        Some("commit") => "active",
                        // State files written before activation_phase was
                        // introduced must be refreshed unconditionally so a
                        // stale PREPARED record can never be reported ACTIVE.
                        _ if allow_unconditional_retry => {
                            state.etag = None;
                            state.configuration_sha256 = None;
                            state.activation_phase = None;
                            atomic_json(&state_path, &state, 0o600)?;
                            return sync_once_with_retry(args, public_endpoints, false);
                        }
                        _ => bail!("Cloud returned 304 without a persisted activation phase"),
                    };
                    report_configuration_status_fields(
                        &client,
                        &cloud,
                        projection_publication_id,
                        projection_content_hash,
                        &etag,
                        reported_state,
                        None,
                    )
                    .context("report unchanged Runtime configuration status")?;
                } else if allow_unconditional_retry {
                    // Pre-existing state files did not persist the publication
                    // identity. Fetch one full response once to establish it.
                    state.etag = None;
                    state.configuration_sha256 = None;
                    atomic_json(&state_path, &state, 0o600)?;
                    return sync_once_with_retry(args, public_endpoints, false);
                }
            }
            let result_state = if activation_rejected {
                "activation_rejected"
            } else {
                "configuration_unchanged"
            };
            write_local_sync_status(
                &args.state_dir,
                result_state,
                activation_rejected.then_some("local_activation_failed"),
            )?;
            println!(
                "{}",
                serde_json::to_string(&SyncResult {
                    schema_version: 1,
                    state: result_state,
                    network_ready: !activation_rejected,
                    configuration_changed: false,
                    etag: state.etag.as_deref(),
                })?
            );
        }
        StatusCode::OK => {
            require_content_type(&response, CONFIGURATION_MEDIA_TYPE)?;
            let etag = required_etag(&response)?;
            let bytes = bounded_response(response, MAX_CONFIGURATION_BYTES)?;
            let configuration: RuntimeConfiguration =
                serde_json::from_slice(&bytes).context("parse Runtime configuration")?;
            validate_configuration(&configuration, &identity)?;
            let segment = decode_envelope(&configuration.segment_snapshot, "segment snapshot")?;
            let projection = decode_envelope(&configuration.site_projection, "site projection")?;
            let peer_projections = decode_peer_projections(&configuration.peer_projection_catalog)?;
            let compatibility_generations =
                decode_compatibility_generations(&configuration.compatibility_generations)?;
            let signed_objects_hash = configuration_objects_digest(
                &segment,
                &projection,
                &configuration.peer_projection_catalog,
                &peer_projections,
                &configuration.compatibility_generations,
                &compatibility_generations,
            );
            let digest = configuration_delivery_digest(&configuration, &signed_objects_hash)?;
            let expected = etag
                .strip_prefix("\"sha256-")
                .and_then(|value| value.strip_suffix('"'))
                .context("invalid Runtime configuration ETag")?;
            if digest != expected {
                bail!("Runtime configuration body does not match its ETag")
            }
            if let Err(error) = verify_control_with_core(
                &args.state_dir,
                args.core.as_deref(),
                &configuration,
                &identity,
                &segment,
                &projection,
                args.invocation_control.as_ref(),
            ) {
                if local_operation_unavailable(&error) {
                    return Err(error);
                }
                report_configuration_status(
                    &client,
                    &cloud,
                    &configuration,
                    &etag,
                    "rejected",
                    Some("core_verification_failed"),
                )
                .context("report rejected Core verification to Cloud")?;
                return Err(error);
            }
            if let Err(error) = verify_compatibility_with_core(
                &args.state_dir,
                args.core.as_deref(),
                &configuration,
                &identity,
                &compatibility_generations,
                args.invocation_control.as_ref(),
            ) {
                if local_operation_unavailable(&error) {
                    return Err(error);
                }
                report_configuration_status(
                    &client,
                    &cloud,
                    &configuration,
                    &etag,
                    "rejected",
                    Some("core_compatibility_verification_failed"),
                )
                .context("report rejected compatibility verification to Cloud")?;
                return Err(error);
            }
            let discovery = match discover_control_with_core(
                &args.state_dir,
                args.core.as_deref(),
                &configuration,
                &identity,
                &segment,
                &projection,
                args.invocation_control.as_ref(),
            ) {
                Ok(report) => report,
                Err(error) => {
                    if local_operation_unavailable(&error) {
                        return Err(error);
                    }
                    report_configuration_status(
                        &client,
                        &cloud,
                        &configuration,
                        &etag,
                        "rejected",
                        Some("core_discovery_failed"),
                    )?;
                    return Err(error);
                }
            };
            let core = resolve_core(args.core.as_deref())?;
            let resolved_grants = match resolve_grants(
                &args.state_dir,
                &core,
                &client,
                &cloud,
                &identity,
                &configuration,
                &discovery,
            ) {
                Ok(grants) => grants,
                Err(error) => {
                    let error_code = grant::resolution_error_code(&error);
                    let retryable = local_operation_unavailable(&error)
                        || grant::resolution_is_retryable(&error);
                    eprintln!(
                        "level=error event=sdwan_grant_resolution_failed stage={} error_code={} retryable={} error={}",
                        grant::resolution_error_stage(&error), error_code, retryable,
                        sanitize_log_value(&format!("{error:#}"))
                    );
                    if error_code == "route_policy_resync_required" {
                        // Force one unconditional fetch of the latest policy,
                        // keeping active receipts/Core and old flows intact.
                        state.request_policy_resync();
                        atomic_json(&state_path, &state, 0o600)?;
                        write_local_sync_status(
                            &args.state_dir,
                            "configuration_resync_required",
                            Some(error_code),
                        )?;
                        if allow_unconditional_retry {
                            return sync_once_with_retry(args, public_endpoints, false);
                        }
                    }
                    if retryable {
                        return Err(error);
                    }
                    report_configuration_status(
                        &client,
                        &cloud,
                        &configuration,
                        &etag,
                        "rejected",
                        Some(error_code),
                    )?;
                    return Err(error);
                }
            };
            let discovery_bytes = serde_json::to_vec(&discovery)?;
            checkpoint(args.invocation_control.as_ref())?;
            publish_configuration_generation(
                &args.state_dir,
                &digest,
                &segment,
                &projection,
                &configuration.peer_projection_catalog,
                &peer_projections,
                &configuration.compatibility_generations,
                &compatibility_generations,
                configuration.route_signing_public_key.as_bytes(),
                &bytes,
                &discovery_bytes,
                configuration.activation_phase == "commit",
            )?;
            if configuration.activation_phase == "prepare" {
                report_configuration_status(
                    &client,
                    &cloud,
                    &configuration,
                    &etag,
                    "prepared",
                    None,
                )
                .context("report prepared Runtime configuration to Cloud")?;
                state.activation_required = false;
                state.activation_rejected_etag = None;
                state.activation_rejected_at_unix = None;
                state.etag = Some(etag);
                state.configuration_sha256 = Some(digest);
                state.projection_publication_id = Some(configuration.projection_publication_id);
                state.projection_content_hash = Some(configuration.projection_content_hash.clone());
                state.activation_phase = Some(configuration.activation_phase.clone());
                atomic_json(&state_path, &state, 0o600)?;
                write_local_sync_status(&args.state_dir, "configuration_prepared", None)?;
                println!(
                    "{}",
                    serde_json::to_string(&SyncResult {
                        schema_version: 1,
                        state: "configuration_prepared",
                        network_ready: true,
                        configuration_changed: false,
                        etag: state.etag.as_deref(),
                    })?
                );
                return Ok(());
            }
            let activation_result = if let Some(server_config) = args.server_config.as_deref() {
                activation_required(true, &configuration, &discovery).then(|| {
                    publish_server_activation(
                        &args.state_dir,
                        &identity_dir,
                        &core,
                        server_config,
                        args.proxy_config.as_deref(),
                        &cloud_endpoints,
                        &etag,
                        &digest,
                        &configuration,
                        &identity,
                        &segment,
                        &projection,
                        &peer_projections,
                        &compatibility_generations,
                        &discovery,
                        &resolved_grants,
                        args.invocation_control.as_ref(),
                    )
                })
            } else {
                activation_required(false, &configuration, &discovery).then(|| {
                    publish_client_activation(
                        &args.state_dir,
                        &identity_dir,
                        &core,
                        &cloud_endpoints,
                        &etag,
                        &digest,
                        &configuration,
                        &identity,
                        &segment,
                        &projection,
                        &peer_projections,
                        &compatibility_generations,
                        &discovery,
                        &resolved_grants,
                        args.invocation_control.as_ref(),
                    )
                })
            };
            if let Some(result) = activation_result {
                result?;
                state.activation_required = true;
                state.activation_rejected_etag = None;
                state.activation_rejected_at_unix = None;
            } else {
                request_local_activation_withdrawal(&args.state_dir)?;
                state.activation_required = false;
                state.activation_rejected_etag = None;
                state.activation_rejected_at_unix = None;
            }
            state.etag = Some(etag);
            state.configuration_sha256 = Some(digest);
            state.server_activation_revision = if args.server_config.is_some() { 4 } else { 0 };
            state.server_configuration_sha256 = server_configuration_sha256;
            state.projection_publication_id = Some(configuration.projection_publication_id);
            state.projection_content_hash = Some(configuration.projection_content_hash.clone());
            state.activation_phase = Some(configuration.activation_phase.clone());
            atomic_json(&state_path, &state, 0o600)?;
            let result_state = if state.activation_required {
                "activation_pending"
            } else {
                "configuration_updated"
            };
            write_local_sync_status(&args.state_dir, result_state, None)?;
            println!(
                "{}",
                serde_json::to_string(&SyncResult {
                    schema_version: 1,
                    state: result_state,
                    network_ready: !state.activation_required,
                    configuration_changed: true,
                    etag: state.etag.as_deref(),
                })?
            );
        }
        status => bail!("Cloud Runtime configuration request failed with HTTP {status}"),
    }
    if let Err(error) = report_runtime_telemetry(&client, &cloud, &args.state_dir, &args.run_dir) {
        eprintln!(
            "level=warn event=runtime_telemetry_report_failed error={}",
            sanitize_log_value(&format!("{error:#}"))
        );
    }
    Ok(())
}

fn report_runtime_telemetry(
    client: &SyncClient,
    cloud: &Url,
    state_dir: &Path,
    run_dir: &Path,
) -> Result<()> {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("read kernel boot id")?
        .trim()
        .parse::<Uuid>()
        .context("parse kernel boot id")?;
    let observed_monotonic_ms = monotonic_millis()?.max(1);
    let sample_path = state_dir.join("runtime-telemetry-sample-v1.json");
    let previous_sample =
        read_bounded_json::<RuntimeTelemetrySample>(&sample_path, MAX_PROFILE_BYTES)
            .ok()
            .filter(|sample| sample.schema_version == 1 && sample.boot_id == boot_id);
    let sequence = previous_sample
        .as_ref()
        .map_or(observed_monotonic_ms, |sample| {
            observed_monotonic_ms.max(sample.sequence.saturating_add(1))
        });
    let core_status = read_active_core_status(state_dir, run_dir, true)?;
    let verified_snapshot = match verified_local_runtime_snapshot(state_dir, run_dir) {
        Ok(snapshot) => Some(snapshot),
        Err(error) => {
            eprintln!(
                "level=warn event=runtime_snapshot_telemetry_omitted reason={}",
                sanitize_log_value(&format!("{error:#}"))
            );
            None
        }
    };
    let current_sample = core_status
        .as_ref()
        .filter(|status| status.schema_version >= 2)
        .map(|status| runtime_telemetry_sample(boot_id, sequence, observed_monotonic_ms, status));
    let performance = derive_runtime_performance(
        core_status.as_ref(),
        previous_sample.as_ref(),
        current_sample.as_ref(),
    );
    let path_performance = match derive_runtime_paths(
        core_status.as_ref(),
        previous_sample.as_ref(),
        current_sample.as_ref(),
    ) {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!(
                "level=warn event=runtime_path_telemetry_omitted reason={}",
                sanitize_log_value(&format!("{error:#}"))
            );
            Vec::new()
        }
    };
    let local_lifecycle = core_status.as_ref().map_or("inactive", |status| {
        if status.fail_open_required {
            "fail_open"
        } else if status.steering_suspended {
            "starting"
        } else {
            status.lifecycle.as_str()
        }
    });
    atomic_json(
        &state_dir.join("runtime-performance-v1.json"),
        &LocalRuntimePerformance {
            schema_version: 1,
            observed_at_unix: unix_now()?,
            lifecycle: local_lifecycle,
            forwarding_active: core_status.as_ref().is_some_and(core_data_plane_ready),
            performance: &performance,
            paths: &path_performance,
        },
        0o600,
    )?;
    let local_networks = match discover_local_networks(client.control.as_ref()) {
        Ok(networks) => Some(networks),
        Err(error) => {
            eprintln!(
                "level=warn event=local_network_telemetry_omitted reason={}",
                sanitize_log_value(&format!("{error:#}"))
            );
            None
        }
    };
    let local_status = read_local_runtime_status(state_dir).ok();
    let lifecycle = if core_status
        .as_ref()
        .is_some_and(|status| status.fail_open_required)
    {
        "fail_open"
    } else if core_status
        .as_ref()
        .is_some_and(|status| status.steering_suspended)
    {
        "starting"
    } else if let Some(status) = core_status.as_ref() {
        match status.lifecycle.as_str() {
            "active" => "active",
            "starting" => "starting",
            "degraded" => "degraded",
            "failed" => "fail_open",
            _ => "unknown",
        }
    } else if let Some((state, _, _, _)) = verified_snapshot.as_ref() {
        match *state {
            "fail-open" => "fail_open",
            "reconnecting" => "starting",
            "running" => "active",
            _ => "unknown",
        }
    } else {
        match local_status
            .as_ref()
            .map(|status| status.runtime.state.as_str())
        {
            Some("fail-open") => "fail_open",
            Some("stopped") => "stopped",
            Some("reconnecting" | "running") => "starting",
            _ => "unknown",
        }
    };
    let empty = CoreRuntimeStatus {
        schema_version: 1,
        generation: 0,
        policy_generation: 0,
        pid: 0,
        lifecycle: "unknown".into(),
        dataplane_phase: Some("control_received".into()),
        configured_peers: 0,
        active_peers: 0,
        required_route_owners: 0,
        ready_route_owners: 0,
        failed_prefixes: Vec::new(),
        fail_open_required: lifecycle == "fail_open",
        steering_suspended: false,
        last_error_code: None,
        last_error_detail: None,
        counters: CorePacketCounters::default(),
        paths: Vec::new(),
        reconnects: 0,
        path_changes: 0,
        transport_mode: None,
    };
    let status = core_status.as_ref().unwrap_or(&empty);
    let effective_policy_generation = core_policy_generation(status);
    let policy_generation =
        (effective_policy_generation != 0).then_some(effective_policy_generation);
    let route_diagnostics = match read_route_diagnostics(run_dir, status.generation) {
        Ok(diagnostics) => diagnostics,
        Err(error) => {
            eprintln!(
                "level=warn event=route_diagnostics_telemetry_omitted reason={}",
                sanitize_log_value(&format!("{error:#}"))
            );
            None
        }
    };
    let reported_error_code = status
        .last_error_code
        .as_deref()
        .or_else(|| verified_snapshot.as_ref()?.3.as_deref())
        .or_else(|| local_status.as_ref()?.runtime.last_error_code.as_deref());
    let reported_error_detail = status.last_error_detail.as_deref();
    let telemetry_endpoint = endpoint(cloud, "auth/v1/runtime/telemetry")?;
    let telemetry = RuntimeTelemetry {
        schema_version: 1,
        boot_id,
        sequence,
        lifecycle,
        dataplane_phase: status.dataplane_phase.as_deref(),
        configured_peers: status.configured_peers,
        active_peers: status.active_peers,
        required_route_owners: status.required_route_owners,
        ready_route_owners: status.ready_route_owners,
        route_diagnostics: route_diagnostics.as_ref(),
        failed_route_prefixes: &status.failed_prefixes,
        fail_open_required: lifecycle == "fail_open",
        last_error_code: reported_error_code,
        last_error_detail: reported_error_detail,
        rtt_ms: performance.rtt_ms,
        jitter_ms: performance.jitter_ms,
        packet_loss_ppm: performance.packet_loss_ppm,
        rx_bps: performance.rx_bps,
        tx_bps: performance.tx_bps,
        reconnects: performance.reconnects,
        path_changes: performance.path_changes,
        transport_mode: status.transport_mode.as_deref(),
        // Keep runtime_generation as the active projection generation for
        // rolling compatibility with older Cloud deployments.
        runtime_generation: policy_generation,
        tunnel_generation: (status.generation != 0).then_some(status.generation),
        policy_generation,
        paths: &path_performance,
        local_networks: local_networks.as_deref(),
    };
    let response = client
        .send(client.put(telemetry_endpoint.clone()).json(&telemetry))
        .context("report Runtime telemetry")?;
    // A newly committed activation can briefly race Cloud's configuration
    // status row. Cloud quite correctly rejects path identities from the new
    // publication while its ACTIVE row still names the previous one. Preserve
    // the aggregate health heartbeat and retry without path details; the next
    // report will restore paths once the publication status catches up.
    let response = if response.status() == StatusCode::CONFLICT && !telemetry.paths.is_empty() {
        eprintln!(
            "level=info event=runtime_telemetry_path_conflict_retry paths={} generation={} \
             reason=cloud_publication_status_not_caught_up",
            telemetry.paths.len(),
            status.generation,
        );
        client
            .send(client.put(telemetry_endpoint).json(&RuntimeTelemetry {
                paths: &[],
                ..telemetry
            }))
            .context("retry Runtime telemetry without paths")?
    } else {
        response
    };
    if response.status() != StatusCode::NO_CONTENT {
        bail!(
            "Cloud rejected Runtime telemetry with HTTP {}",
            response.status()
        )
    }
    if let Some(sample) = current_sample {
        atomic_json(&sample_path, &sample, 0o600)?;
    }
    Ok(())
}

fn read_route_diagnostics(
    run_dir: &Path,
    runtime_generation: u64,
) -> Result<Option<RuntimeRouteDiagnostics>> {
    if runtime_generation == 0 {
        return Ok(None);
    }
    let path = run_dir.join("route-diagnostics-v1.json");
    let value = match read_bounded_json::<RouteDiagnosticsFile>(&path, 64 * 1024) {
        Ok(value) => value,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error).context("read route diagnostics"),
    };
    let valid_hash = |hash: &str| {
        hash.len() == 64
            && hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let error_valid = value.last_error_code.as_deref().is_none_or(|code| {
        !code.is_empty()
            && code.len() <= 80
            && code
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    });
    let probe_valid = match value.probe_state.as_str() {
        "unreported" => {
            value.probe_targets == 0
                && value.probe_successes == 0
                && value.probe_rtt_ms.is_none()
                && value.probe_checked_at_unix.is_none()
        }
        "pending" => {
            value.probe_successes <= value.probe_targets && value.probe_checked_at_unix.is_none()
        }
        "succeeded" => {
            value.probe_targets > 0
                && value.probe_successes == value.probe_targets
                && value.probe_checked_at_unix.is_some()
        }
        "failed" => {
            value.probe_targets > 0
                && value.probe_successes < value.probe_targets
                && value.probe_checked_at_unix.is_some()
        }
        _ => false,
    };
    let consistent = value.integrity != "consistent"
        || (value.expected_snapshot_sha256 == value.observed_snapshot_sha256
            && value.expected_routes == value.observed_routes
            && value.orphaned_routes == 0
            && value.active_issues.is_empty());
    let valid_issue = |issue: &RuntimeRouteIssue| {
        let (address, length) = issue.prefix.split_once('/').unwrap_or(("", ""));
        let address = address.parse::<Ipv4Addr>().ok();
        let length = length.parse::<u8>().ok();
        let canonical_prefix = address.zip(length).is_some_and(|(address, length)| {
            length <= 32 && ipv4_network(address, length) == address
        });
        canonical_prefix
            && (20_000..=20_999).contains(&issue.table_id)
            && matches!(issue.expected_kind.as_str(), "absent" | "link" | "throw")
            && matches!(
                issue.observed_kind.as_str(),
                "missing" | "link" | "throw" | "unrecognized"
            )
            && matches!(
                issue.reason.as_str(),
                "missing_route"
                    | "stale_failed_prefix_throw"
                    | "stale_active_route"
                    | "route_metrics_mismatch"
                    | "route_attributes_mismatch"
                    | "undeclared_route"
            )
            && matches!(
                issue.action.as_str(),
                "restore_signed_route" | "suspend_steering_and_require_review"
            )
    };
    let issues_valid = value.active_issues.len() <= 64
        && value.last_recovered_issues.len() <= 64
        && value.active_issues.iter().all(valid_issue)
        && value.last_recovered_issues.iter().all(valid_issue)
        && (value.schema_version != 1
            || (value.active_issues.is_empty() && value.last_recovered_issues.is_empty()))
        && (value.active_issues.is_empty() || value.integrity != "consistent")
        && (value.last_recovered_issues.is_empty() || value.last_recovered_at_unix.is_some());
    let now = unix_now()?;
    if !matches!(value.schema_version, 1 | 2)
        || value.generation != runtime_generation
        || !matches!(
            value.integrity.as_str(),
            "consistent" | "drifted" | "reconciling" | "failed"
        )
        || !valid_hash(&value.expected_snapshot_sha256)
        || !valid_hash(&value.observed_snapshot_sha256)
        || value.expected_routes > 8192
        || value.observed_routes > 8192
        || value.orphaned_routes > value.observed_routes
        || value.reconcile_successes > value.reconcile_attempts
        || value.last_checked_at_unix == 0
        || value.last_checked_at_unix > now.saturating_add(300)
        || value
            .last_reconciled_at_unix
            .is_some_and(|timestamp| timestamp == 0 || timestamp > value.last_checked_at_unix)
        || value
            .last_recovered_at_unix
            .is_some_and(|timestamp| timestamp == 0 || timestamp > value.last_checked_at_unix)
        || value
            .last_recovery_duration_ms
            .is_some_and(|duration| duration > 300_000)
        || !error_valid
        || !probe_valid
        || !consistent
        || !issues_valid
    {
        bail!("route diagnostics failed local validation")
    }
    Ok(Some(RuntimeRouteDiagnostics {
        schema_version: value.schema_version,
        integrity: value.integrity,
        expected_snapshot_sha256: value.expected_snapshot_sha256,
        observed_snapshot_sha256: value.observed_snapshot_sha256,
        expected_routes: value.expected_routes,
        observed_routes: value.observed_routes,
        orphaned_routes: value.orphaned_routes,
        reconcile_attempts: value.reconcile_attempts,
        reconcile_successes: value.reconcile_successes,
        last_checked_at_unix: value.last_checked_at_unix,
        last_reconciled_at_unix: value.last_reconciled_at_unix,
        last_recovered_at_unix: value.last_recovered_at_unix,
        last_recovery_duration_ms: value.last_recovery_duration_ms,
        last_error_code: value.last_error_code,
        probe_state: value.probe_state,
        probe_targets: value.probe_targets,
        probe_successes: value.probe_successes,
        probe_rtt_ms: value.probe_rtt_ms,
        probe_checked_at_unix: value.probe_checked_at_unix,
        active_issues: value.active_issues,
        last_recovered_issues: value.last_recovered_issues,
    }))
}

fn discover_local_networks(control: Option<&SyncControl>) -> Result<Vec<LocalNetworkTelemetry>> {
    let output = command_probe::output_controlled(
        ProcessCommand::new("ip").args([
            "-o", "-4", "route", "show", "table", "main", "proto", "kernel", "scope", "link",
        ]),
        MAX_LOCAL_ROUTE_OUTPUT_BYTES,
        LOCAL_ROUTE_DISCOVERY_TIMEOUT,
        control,
    )
    .context("run bounded IPv4 connected-route discovery")?;
    if !output.status.success() {
        bail!(
            "IPv4 connected-route discovery exited with status {}",
            output.status
        )
    }
    let routes = std::str::from_utf8(&output.stdout)
        .context("IPv4 connected-route discovery output is not UTF-8")?;
    Ok(parse_local_networks(routes))
}

fn parse_local_networks(routes: &str) -> Vec<LocalNetworkTelemetry> {
    let mut networks = routes
        .lines()
        .filter_map(parse_local_network_route)
        .collect::<Vec<_>>();
    networks.sort_by(|left, right| {
        (&left.interface_name, &left.cidr, &left.address).cmp(&(
            &right.interface_name,
            &right.cidr,
            &right.address,
        ))
    });
    networks.dedup_by(|current, previous| {
        current.interface_name == previous.interface_name && current.cidr == previous.cidr
    });
    networks.truncate(MAX_LOCAL_NETWORKS);
    networks
}

fn parse_local_network_route(route: &str) -> Option<LocalNetworkTelemetry> {
    let fields = route.split_ascii_whitespace().collect::<Vec<_>>();
    let destination = *fields.first()?;
    if destination == "default" {
        return None;
    }
    let interface_name = route_field(&fields, "dev")?;
    let source = route_field(&fields, "src")?;
    if !valid_interface_name(interface_name) || virtual_interface(interface_name) {
        return None;
    }
    let (network, prefix, cidr) = canonical_ipv4_cidr(destination)?;
    let address = source.parse::<Ipv4Addr>().ok()?;
    if excluded_ipv4(network) || excluded_ipv4(address) || ipv4_network(address, prefix) != network
    {
        return None;
    }
    let address_text = address.to_string();
    if cidr.len() > 64 || address_text.len() > 64 {
        return None;
    }
    let network_id = local_network_id(interface_name, &cidr);
    debug_assert_eq!(network_id.len(), 64);
    Some(LocalNetworkTelemetry {
        network_id,
        interface_name: interface_name.to_owned(),
        cidr,
        address: address_text,
        kind: "direct_ipv4",
    })
}

fn route_field<'a>(fields: &'a [&str], name: &str) -> Option<&'a str> {
    fields
        .windows(2)
        .find_map(|pair| (pair[0] == name).then_some(pair[1]))
}

fn valid_interface_name(interface_name: &str) -> bool {
    !interface_name.is_empty()
        && interface_name.len() <= 15
        && interface_name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':' | b'@')
        })
}

fn virtual_interface(interface_name: &str) -> bool {
    let interface_name = interface_name.to_ascii_lowercase();
    interface_name.contains("candy")
        || interface_name.starts_with("tun")
        || interface_name.starts_with("utun")
        || docker_managed_bridge(&interface_name)
        || [
            "docker",
            "podman",
            "cni",
            "flannel",
            "cali",
            "kube",
            "nerdctl",
            "lxc",
            "lxdbr",
            "incusbr",
            "virbr",
            "veth",
            "wg",
            "tailscale",
            "zt",
        ]
        .iter()
        .any(|prefix| interface_name.starts_with(prefix))
}

fn docker_managed_bridge(interface_name: &str) -> bool {
    interface_name.strip_prefix("br-").is_some_and(|suffix| {
        suffix.len() == 12 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn canonical_ipv4_cidr(value: &str) -> Option<(Ipv4Addr, u8, String)> {
    let (address, prefix) = value.split_once('/')?;
    let address = address.parse::<Ipv4Addr>().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    if prefix > 32 {
        return None;
    }
    let network = ipv4_network(address, prefix);
    Some((network, prefix, format!("{network}/{prefix}")))
}

fn ipv4_network(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    Ipv4Addr::from(u32::from(address) & mask)
}

fn excluded_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    address.is_unspecified()
        || address.is_loopback()
        || address.is_link_local()
        || !(octets[0] == 10
            || (octets[0] == 172 && (16..=31).contains(&octets[1]))
            || (octets[0] == 192 && octets[1] == 168)
            || (octets[0] == 100 && (64..=127).contains(&octets[1])))
}

fn local_network_id(interface_name: &str, cidr: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"local-network-v1\0");
    digest.update(interface_name.as_bytes());
    digest.update(b"\0");
    digest.update(cidr.as_bytes());
    format!("{:x}", digest.finalize())
}

fn runtime_telemetry_sample(
    boot_id: Uuid,
    sequence: u64,
    observed_monotonic_ms: u64,
    status: &CoreRuntimeStatus,
) -> RuntimeTelemetrySample {
    RuntimeTelemetrySample {
        schema_version: 1,
        boot_id,
        sequence,
        core_pid: status.pid,
        generation: status.generation,
        observed_monotonic_ms,
        tun_bytes_received: status.counters.tun_bytes_received,
        tun_bytes_sent: status.counters.tun_bytes_sent,
        paths: status
            .paths
            .iter()
            .map(|path| {
                (
                    path.peer_attachment_id.clone(),
                    RuntimePathSample {
                        connection_epoch: path.connection_epoch,
                        tx_bytes: path.tx_bytes,
                        rx_bytes: path.rx_bytes,
                        sent_packets: path.sent_packets,
                        lost_packets: path.lost_packets,
                        streams: path
                            .streams
                            .iter()
                            .map(|stream| {
                                (
                                    stream.slot,
                                    RuntimeStreamSample {
                                        stream_id: stream.stream_id,
                                        generation: stream.generation,
                                        tx_bytes: stream.tx_bytes,
                                        rx_bytes: stream.rx_bytes,
                                    },
                                )
                            })
                            .collect(),
                    },
                )
            })
            .collect(),
    }
}

fn derive_runtime_performance(
    status: Option<&CoreRuntimeStatus>,
    previous: Option<&RuntimeTelemetrySample>,
    current: Option<&RuntimeTelemetrySample>,
) -> DerivedRuntimePerformance {
    let Some(status) = status.filter(|status| status.schema_version >= 2) else {
        return DerivedRuntimePerformance::default();
    };
    let rtt_ms = status
        .paths
        .iter()
        .filter(|path| path.rtt_micros > 0)
        .map(|path| micros_to_millis(path.rtt_micros))
        .max();
    let jitter_ms = status
        .paths
        .iter()
        .filter(|path| path.rtt_sample_count >= 2)
        .map(|path| micros_to_millis(path.rtt_variance_micros))
        .max();
    let mut performance = DerivedRuntimePerformance {
        rtt_ms,
        jitter_ms,
        reconnects: Some(status.reconnects),
        path_changes: Some(status.path_changes),
        ..DerivedRuntimePerformance::default()
    };
    let (Some(previous), Some(current)) = (previous, current) else {
        return performance;
    };
    if previous.boot_id != current.boot_id
        || previous.core_pid != current.core_pid
        || previous.generation != current.generation
        || current.observed_monotonic_ms <= previous.observed_monotonic_ms
    {
        return performance;
    }
    let elapsed_ms = current
        .observed_monotonic_ms
        .saturating_sub(previous.observed_monotonic_ms);
    if (1_000..=300_000).contains(&elapsed_ms)
        && current.tun_bytes_received >= previous.tun_bytes_received
        && current.tun_bytes_sent >= previous.tun_bytes_sent
    {
        performance.tx_bps = Some(rate_bps(
            current
                .tun_bytes_received
                .saturating_sub(previous.tun_bytes_received),
            elapsed_ms,
        ));
        performance.rx_bps = Some(rate_bps(
            current
                .tun_bytes_sent
                .saturating_sub(previous.tun_bytes_sent),
            elapsed_ms,
        ));
    }
    let mut sent_packets = 0_u64;
    let mut lost_packets = 0_u64;
    for (attachment_id, current_path) in &current.paths {
        let Some(previous_path) = previous.paths.get(attachment_id) else {
            continue;
        };
        if current_path.connection_epoch != previous_path.connection_epoch
            || current_path.sent_packets < previous_path.sent_packets
            || current_path.lost_packets < previous_path.lost_packets
        {
            continue;
        }
        sent_packets = sent_packets.saturating_add(
            current_path
                .sent_packets
                .saturating_sub(previous_path.sent_packets),
        );
        lost_packets = lost_packets.saturating_add(
            current_path
                .lost_packets
                .saturating_sub(previous_path.lost_packets),
        );
    }
    if sent_packets > 0 {
        performance.packet_loss_ppm = Some(
            ((u128::from(lost_packets.min(sent_packets)) * 1_000_000) / u128::from(sent_packets))
                as u32,
        );
    }
    performance
}

fn derive_runtime_paths(
    status: Option<&CoreRuntimeStatus>,
    previous: Option<&RuntimeTelemetrySample>,
    current: Option<&RuntimeTelemetrySample>,
) -> Result<Vec<RuntimePathTelemetry>> {
    let Some(status) = status.filter(|status| status.schema_version >= 2) else {
        return Ok(Vec::new());
    };
    if status.paths.len() > 256 {
        bail!("Core Runtime path telemetry exceeds the Cloud reporting bound")
    }
    let interval = previous.zip(current).filter(|(previous, current)| {
        previous.boot_id == current.boot_id
            && previous.core_pid == current.core_pid
            && previous.generation == current.generation
            && current.observed_monotonic_ms > previous.observed_monotonic_ms
            && (1_000..=300_000).contains(
                &current
                    .observed_monotonic_ms
                    .saturating_sub(previous.observed_monotonic_ms),
            )
    });
    status
        .paths
        .iter()
        .map(|path| {
            let mut result = RuntimePathTelemetry {
                peer_attachment_id: canonical_uuid_hex(&path.peer_attachment_id)?,
                candidate_id: path
                    .candidate_id
                    .as_deref()
                    .map(canonical_uuid_hex)
                    .transpose()?,
                path_kind: path.path_kind.clone(),
                transport: path.transport.clone(),
                connection_epoch: path.connection_epoch,
                rtt_ms: (path.rtt_micros > 0).then(|| micros_to_millis(path.rtt_micros)),
                jitter_ms: (path.rtt_sample_count >= 2)
                    .then(|| micros_to_millis(path.rtt_variance_micros)),
                packet_loss_ppm: None,
                rx_bps: None,
                tx_bps: None,
                reconnects: path.reconnects,
                path_changes: path.path_changes,
                transport_mode: path.transport_mode.clone(),
                route_generation: path.route_generation,
                congestion_state: path.congestion_state.clone(),
                stream_count: path.stream_count,
                ready_streams: path.ready_streams,
                probe_misses: path.probe_misses,
                queue_depth: path.queue_depth,
                queue_limit: path.queue_limit,
                last_ack_seq: path.last_ack_seq,
                streams: path
                    .streams
                    .iter()
                    .map(|stream| RuntimeStreamTelemetry {
                        slot: stream.slot,
                        stream_id: stream.stream_id,
                        state: stream.state.clone(),
                        generation: stream.generation,
                        tx_packets: stream.tx_packets,
                        rx_packets: stream.rx_packets,
                        tx_bytes: stream.tx_bytes,
                        rx_bytes: stream.rx_bytes,
                        tx_frames: stream.tx_frames,
                        rx_frames: stream.rx_frames,
                        active_flows: stream.active_flows,
                        queue_depth: stream.queue_depth,
                        queue_limit: stream.queue_limit,
                        queue_peak: stream.queue_peak,
                        last_ack_seq: stream.last_ack_seq,
                        ack_rtt_ms: stream.ack_rtt_micros.map(micros_to_millis),
                        rx_bps: None,
                        tx_bps: None,
                        reset_count: stream.reset_count,
                        decode_errors: stream.decode_errors,
                        high_watermark_hits: stream.high_watermark_hits,
                        low_watermark_hits: stream.low_watermark_hits,
                        blocked_ms: stream.blocked_micros / 1_000,
                        send_window_bytes: stream.send_window_bytes,
                        last_tx_monotonic_ms: stream.last_tx_monotonic_ms,
                        last_rx_monotonic_ms: stream.last_rx_monotonic_ms,
                        last_error_code: stream.last_error_code.clone(),
                    })
                    .collect(),
            };
            let Some((previous, current)) = interval else {
                return Ok(result);
            };
            let Some(previous_path) = previous.paths.get(&path.peer_attachment_id) else {
                return Ok(result);
            };
            let Some(current_path) = current.paths.get(&path.peer_attachment_id) else {
                return Ok(result);
            };
            if previous_path.connection_epoch != current_path.connection_epoch
                || current_path.tx_bytes < previous_path.tx_bytes
                || current_path.rx_bytes < previous_path.rx_bytes
                || current_path.sent_packets < previous_path.sent_packets
                || current_path.lost_packets < previous_path.lost_packets
            {
                return Ok(result);
            }
            let elapsed_ms = current
                .observed_monotonic_ms
                .saturating_sub(previous.observed_monotonic_ms);
            result.tx_bps = Some(rate_bps(
                current_path.tx_bytes.saturating_sub(previous_path.tx_bytes),
                elapsed_ms,
            ));
            result.rx_bps = Some(rate_bps(
                current_path.rx_bytes.saturating_sub(previous_path.rx_bytes),
                elapsed_ms,
            ));
            let sent = current_path
                .sent_packets
                .saturating_sub(previous_path.sent_packets);
            let lost = current_path
                .lost_packets
                .saturating_sub(previous_path.lost_packets);
            if sent > 0 {
                result.packet_loss_ppm =
                    Some(((u128::from(lost.min(sent)) * 1_000_000) / u128::from(sent)) as u32);
            }
            for stream in &mut result.streams {
                let Some(previous_stream) = previous_path.streams.get(&stream.slot) else {
                    continue;
                };
                let Some(current_stream) = current_path.streams.get(&stream.slot) else {
                    continue;
                };
                if current_stream.stream_id != previous_stream.stream_id
                    || current_stream.generation != previous_stream.generation
                    || current_stream.tx_bytes < previous_stream.tx_bytes
                    || current_stream.rx_bytes < previous_stream.rx_bytes
                {
                    continue;
                }
                stream.tx_bps = Some(rate_bps(
                    current_stream
                        .tx_bytes
                        .saturating_sub(previous_stream.tx_bytes),
                    elapsed_ms,
                ));
                stream.rx_bps = Some(rate_bps(
                    current_stream
                        .rx_bytes
                        .saturating_sub(previous_stream.rx_bytes),
                    elapsed_ms,
                ));
            }
            Ok(result)
        })
        .collect()
}

fn canonical_uuid_hex(value: &str) -> Result<String> {
    validate_hex(value, 16, "Runtime path identifier")?;
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &value[..8],
        &value[8..12],
        &value[12..16],
        &value[16..20],
        &value[20..]
    ))
}

fn micros_to_millis(value: u64) -> u32 {
    value
        .saturating_add(999)
        .saturating_div(1_000)
        .min(u64::from(u32::MAX)) as u32
}

fn rate_bps(bytes: u64, elapsed_ms: u64) -> u64 {
    ((u128::from(bytes) * 8_000) / u128::from(elapsed_ms.max(1))).min(u128::from(u64::MAX)) as u64
}

fn read_active_core_status(
    state_dir: &Path,
    run_dir: &Path,
    allow_legacy_status: bool,
) -> Result<Option<CoreRuntimeStatus>> {
    let Some((descriptor, _proof)) = read_active_activation(state_dir)? else {
        return Ok(None);
    };
    // The proof's Agent PID identifies the process that committed the
    // activation, not the process serving it after a restart. Validate the
    // current Core PID and ownership below instead.
    let activation_id = &descriptor.activation_id;
    let activation_status = run_dir.join(format!("sdwan-{activation_id}.status.json"));
    let legacy_status = run_dir.join("sdwan-status.json");
    let status = if activation_status.exists() {
        Some(
            read_bounded_json::<CoreRuntimeStatus>(&activation_status, MAX_PROFILE_BYTES)
                .context("read activation-specific Core Runtime status")?,
        )
    } else if allow_legacy_status && legacy_status.exists() {
        // Older Runtime releases shared this path with the product status
        // consumed by LuCI. A product-status document is not a Core readiness
        // failure and must not prevent a current per-activation status from
        // being consumed after an upgrade.
        read_bounded_json::<CoreRuntimeStatus>(&legacy_status, MAX_PROFILE_BYTES).ok()
    } else {
        None
    };
    let Some(status) = status else {
        return Ok(None);
    };
    if core_policy_generation(&status) != descriptor.projection_generation {
        return Ok(None);
    }
    if !valid_core_status_metadata(&status)? {
        bail!("active Core Runtime status is invalid")
    }
    if !process_is_alive_and_owned_by_state(status.pid, state_dir)? {
        return Ok(None);
    }
    Ok(Some(status))
}

fn read_active_activation(
    state_dir: &Path,
) -> Result<Option<(ActivationDescriptor, ActiveActivationProof)>> {
    let active = state_dir.join("active");
    let target = match fs::read_link(&active) {
        Ok(target) => target,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("read active Runtime pointer"),
    };
    let components = target.components().collect::<Vec<_>>();
    if components.len() != 2
        || components[0] != std::path::Component::Normal("activations".as_ref())
    {
        bail!("active Runtime pointer has an invalid target")
    }
    let activation_id = components[1]
        .as_os_str()
        .to_str()
        .context("active Runtime pointer id is not UTF-8")?;
    validate_hex(activation_id, 32, "active Runtime activation id")?;
    let activation_directory = state_dir.join(&target);
    let metadata =
        fs::symlink_metadata(&activation_directory).context("inspect active Runtime activation")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("active Runtime activation must be a real directory")
    }
    let descriptor: ActivationDescriptor = read_bounded_json(
        &activation_directory.join("activation-v1.json"),
        MAX_PROFILE_BYTES,
    )?;
    if !valid_active_descriptor(&descriptor, activation_id)? {
        bail!("active Runtime activation descriptor is invalid")
    }
    let Some(proof) = active_activation_proof(state_dir, &target, &descriptor)? else {
        return Ok(None);
    };
    Ok(Some((descriptor, proof)))
}

// A committed proof is durable evidence of the activation even after the
// one-shot agent receipt has been consumed by a previous sync run. Rebuild the
// status payload from that proof so Cloud cannot retain a stale REJECTED row.
fn read_committed_activation_outcome(state_dir: &Path) -> Result<Option<ActivationOutcome>> {
    let Some((descriptor, proof)) = read_active_activation(state_dir)? else {
        return Ok(None);
    };
    Ok(Some(ActivationOutcome {
        receipt: ActivationReadyReceipt {
            schema_version: 1,
            activation_id: proof.activation_id,
            candidate_target: proof.candidate_target,
            generation: proof.projection_generation,
            agent_pid: proof.agent_pid,
            state: "committed".into(),
            error_code: None,
            core_proof: None,
        },
        descriptor,
    }))
}

fn valid_active_descriptor(descriptor: &ActivationDescriptor, activation_id: &str) -> Result<bool> {
    validate_hex(
        &descriptor.delivery_sha256,
        32,
        "active activation delivery digest",
    )?;
    validate_hex(
        &descriptor.projection_content_hash,
        32,
        "active activation projection digest",
    )?;
    Ok(descriptor.schema_version == 1
        && descriptor.activation_id == activation_id
        && descriptor.delivery_etag == format!("\"sha256-{}\"", descriptor.delivery_sha256)
        && descriptor.segment_generation > 0
        && descriptor.projection_generation > 0
        && matches!(descriptor.core_role.as_str(), "client_sdwan" | "server")
        && !descriptor.core_config.is_empty()
        && !descriptor.netd_declaration.is_empty()
        && descriptor.grant_refresh_after_unix <= descriptor.grant_expires_at_unix)
}

fn active_activation_proof(
    state_dir: &Path,
    active_target: &Path,
    descriptor: &ActivationDescriptor,
) -> Result<Option<ActiveActivationProof>> {
    let path = state_dir.join("active-activation-v1.json");
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect committed activation proof"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_PROFILE_BYTES
    {
        bail!("committed activation proof must be a bounded regular file")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o777 != 0o600 {
            bail!("committed activation proof must have mode 0600")
        }
        let owner = fs::symlink_metadata(state_dir).context("inspect SD-WAN state owner")?;
        if metadata.uid() != owner.uid() || metadata.gid() != owner.gid() {
            bail!("committed activation proof owner does not match the state owner")
        }
    }
    let proof: ActiveActivationProof = read_bounded_json(&path, MAX_PROFILE_BYTES)?;
    let target = active_target
        .to_str()
        .context("active Runtime target is not UTF-8")?;
    if proof.schema_version != 1
        || proof.activation_id != descriptor.activation_id
        || proof.candidate_target != target
        || proof.projection_generation != descriptor.projection_generation
        || proof.delivery_etag != descriptor.delivery_etag
        || proof.agent_pid == 0
        || proof.state != "committed"
        || proof.committed_at_unix == 0
    {
        bail!("committed activation proof does not match the active Runtime activation")
    }
    Ok(Some(proof))
}

fn valid_core_status_metadata(status: &CoreRuntimeStatus) -> Result<bool> {
    let valid = matches!(status.schema_version, 1..=3)
        && status.pid != 0
        && matches!(
            status.lifecycle.as_str(),
            "starting" | "active" | "stopping" | "stopped" | "failed" | "degraded"
        )
        && status.active_peers <= status.configured_peers
        && status.ready_route_owners <= status.required_route_owners
        && status.ready_route_owners <= status.active_peers
        && !status.last_error_code.as_deref().is_some_and(|value| {
            value.is_empty()
                || value.len() > 80
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        });
    if valid && status.schema_version >= 2 {
        validate_core_path_status(status)?;
    }
    Ok(valid)
}

fn process_is_alive_and_owned_by_state(pid: u32, state_dir: &Path) -> Result<bool> {
    if !process_is_alive(pid) {
        return Ok(false);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let process = match fs::metadata(format!("/proc/{pid}")) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error).context("inspect Runtime process owner"),
        };
        let state = fs::symlink_metadata(state_dir).context("inspect SD-WAN state owner")?;
        Ok(process.uid() == state.uid())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = state_dir;
        Ok(true)
    }
}

fn validate_core_path_status(status: &CoreRuntimeStatus) -> Result<()> {
    if status.paths.len() > status.configured_peers as usize || status.paths.len() > 256 {
        bail!("Core Runtime path count exceeds configured peer limit")
    }
    // Transport stream readiness and route-peer readiness are independent:
    // during policy replacement/probing a QUIC stream can remain ready while
    // its peer is temporarily Connecting and excluded from active_peers.
    // Keep validating the path list itself, but do not compare these counts.
    let mut paths = BTreeMap::new();
    for path in &status.paths {
        validate_hex(&path.peer_attachment_id, 16, "Core path peer attachment id")?;
        if let Some(candidate_id) = &path.candidate_id {
            validate_hex(candidate_id, 16, "Core path candidate id")?;
        }
        if !matches!(path.path_kind.as_str(), "direct" | "relay")
            || !matches!(path.transport.as_str(), "quic_stream" | "quic_udp")
            || path.connection_epoch == 0
            || path.lost_packets > path.sent_packets
            || path.rtt_micros > 60_000_000
            || path.rtt_variance_micros > 60_000_000
            || path.path_mtu < 1_200
            || path.congestion_window_bytes == 0
            || path.reconnects > status.reconnects
            || path.path_changes > status.path_changes
            || paths.insert(&path.peer_attachment_id, ()).is_some()
            || path.streams.len() > 8
            || path.streams.iter().any(|stream| {
                stream.stream_id == 0
                    || stream.generation == 0
                    || stream.queue_depth > stream.queue_limit
                    || stream.queue_peak < stream.queue_depth
                    || stream
                        .last_ack_seq
                        .is_some_and(|ack| ack > stream.tx_packets)
            })
        {
            bail!("active Core Runtime path telemetry is invalid")
        }
        let _ = (path.tx_bytes, path.rx_bytes);
    }
    Ok(())
}

fn process_is_alive(pid: u32) -> bool {
    if pid > i32::MAX as u32 {
        return false;
    }
    #[cfg(unix)]
    {
        let result = unsafe { nix::libc::kill(pid as nix::libc::pid_t, 0) };
        result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(nix::libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn read_local_runtime_status(state_dir: &Path) -> Result<LocalRuntimeStatus> {
    let status: LocalRuntimeStatus =
        read_bounded_json(&state_dir.join("status-v1.json"), MAX_PROFILE_BYTES)?;
    if status.schema_version != 1 {
        bail!("local Runtime status has an unsupported schema")
    }
    Ok(status)
}

fn monotonic_millis() -> Result<u64> {
    let uptime = fs::read_to_string("/proc/uptime").context("read monotonic clock")?;
    let seconds = uptime
        .split_whitespace()
        .next()
        .context("kernel uptime is empty")?
        .parse::<f64>()
        .context("parse kernel uptime")?;
    if !seconds.is_finite() || seconds < 0.0 {
        bail!("kernel uptime is invalid")
    }
    Ok((seconds * 1000.0) as u64)
}

fn sanitize_log_value(value: &str) -> String {
    value
        .chars()
        .take(512)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn reconcile_transport_identity(
    args: &Args,
    public_endpoints: &[SocketAddr],
    client: &SyncClient,
    cloud: &Url,
    identity: &DeviceIdentity,
) -> Result<()> {
    if public_endpoints.is_empty() {
        return Ok(());
    }
    let server_config = args
        .server_config
        .as_deref()
        .context("explicit public-endpoint requires --server-config")?;
    let core = resolve_core(args.core.as_deref())?;
    let inspected = transport_identity::inspect_core(&core, server_config)?;
    let desired = transport_identity::build_registration(&inspected, public_endpoints)?;
    let outcome = transport_identity::reconcile(
        &args.state_dir.join("transport-identity-state-v1.json"),
        transport_identity::IdentityBinding {
            device_id: identity.device_id,
            device_key_id: identity.device_key_id,
        },
        desired,
        |request| {
            transport_identity::put_to_cloud(
                client,
                endpoint(cloud, "auth/v1/runtime/transport-identity")?,
                request,
            )
        },
    )?;
    eprintln!(
        "level=info event=transport_identity_reconciled outcome={outcome:?} endpoint_count={}",
        public_endpoints.len()
    );
    Ok(())
}

fn write_local_sync_status(state_dir: &Path, state: &str, error_code: Option<&str>) -> Result<()> {
    let updated_at = unix_now()?;
    atomic_json(
        &state_dir.join("cloud-sync-status-v1.json"),
        &LocalSyncStatus {
            schema_version: 1,
            state,
            updated_at,
            error_code,
        },
        0o600,
    )
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("read system clock")?
        .as_secs())
}

fn candidate_activation_directory(state_dir: &Path) -> Result<Option<PathBuf>> {
    let candidate = state_dir.join("candidate");
    let metadata = match fs::symlink_metadata(&candidate) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect Runtime candidate pointer"),
    };
    if !metadata.file_type().is_symlink() {
        bail!("Runtime candidate pointer must be a symbolic link")
    }
    let target = fs::read_link(&candidate).context("read Runtime candidate pointer")?;
    let components = target.components().collect::<Vec<_>>();
    if components.len() != 2
        || components[0] != std::path::Component::Normal("activations".as_ref())
        || !matches!(components[1], std::path::Component::Normal(_))
    {
        bail!("Runtime candidate pointer has an invalid target")
    }
    let id = components[1]
        .as_os_str()
        .to_str()
        .context("Runtime candidate id is not UTF-8")?;
    validate_hex(id, 32, "Runtime candidate id")?;
    let directory = state_dir.join(target);
    let directory_metadata =
        fs::symlink_metadata(&directory).context("inspect Runtime candidate activation")?;
    if directory_metadata.file_type().is_symlink() || !directory_metadata.is_dir() {
        bail!("Runtime candidate activation must be a real directory")
    }
    Ok(Some(directory))
}

fn candidate_descriptor(state_dir: &Path) -> Result<Option<ActivationDescriptor>> {
    let Some(directory) = candidate_activation_directory(state_dir)? else {
        return Ok(None);
    };
    let descriptor: ActivationDescriptor =
        read_bounded_json(&directory.join("activation-v1.json"), MAX_PROFILE_BYTES)?;
    validate_hex(&descriptor.activation_id, 32, "activation id")?;
    validate_hex(
        &descriptor.delivery_sha256,
        32,
        "activation delivery digest",
    )?;
    if descriptor.schema_version != 1
        || directory.file_name().and_then(|name| name.to_str())
            != Some(descriptor.activation_id.as_str())
        || descriptor.delivery_etag != format!("\"sha256-{}\"", descriptor.delivery_sha256)
        || descriptor.segment_generation == 0
        || descriptor.projection_generation == 0
        || descriptor.grant_refresh_after_unix > descriptor.grant_expires_at_unix
    {
        bail!("Runtime candidate activation descriptor is invalid")
    }
    Ok(Some(descriptor))
}

fn candidate_matches_delivery(state_dir: &Path, etag: &str) -> Result<bool> {
    Ok(candidate_descriptor(state_dir)?.is_some_and(|descriptor| descriptor.delivery_etag == etag))
}

fn candidate_grant_refresh_due(state_dir: &Path) -> Result<bool> {
    let Some(descriptor) = candidate_descriptor(state_dir)? else {
        return Ok(true);
    };
    if descriptor.grant_refresh_after_unix == 0 && descriptor.grant_expires_at_unix == 0 {
        return Ok(false);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("read system time for candidate Grant refresh")?
        .as_secs();
    Ok(now >= descriptor.grant_refresh_after_unix || now >= descriptor.grant_expires_at_unix)
}

fn read_activation_ready_receipt(state_dir: &Path) -> Result<Option<ActivationOutcome>> {
    let path = state_dir.join("activation-ready-v1.json");
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect SD-WAN activation receipt"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("SD-WAN activation receipt must be a regular file")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o777 != 0o600 {
            bail!("SD-WAN activation receipt must have mode 0600")
        }
        let owner = fs::symlink_metadata(state_dir).context("inspect SD-WAN state owner")?;
        if metadata.uid() != owner.uid() || metadata.gid() != owner.gid() {
            bail!("SD-WAN activation receipt owner does not match the state owner")
        }
    }
    let receipt: ActivationReadyReceipt = read_bounded_json(&path, MAX_PROFILE_BYTES)?;
    validate_hex(&receipt.activation_id, 32, "activation receipt id")?;
    let expected_target = format!("activations/{}", receipt.activation_id);
    if !matches!(receipt.schema_version, 1 | 2)
        || !matches!(receipt.state.as_str(), "committed" | "rejected")
        || receipt.candidate_target != expected_target
        || receipt.generation == 0
        || receipt.agent_pid == 0
    {
        bail!("SD-WAN activation receipt metadata is invalid")
    }
    let candidate = state_dir.join("candidate");
    match fs::read_link(&candidate) {
        Ok(target) if target == Path::new(&receipt.candidate_target) => {}
        Ok(_) => {
            clear_activation_ready_receipt(state_dir)?;
            return Ok(None);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            clear_activation_ready_receipt(state_dir)?;
            return Ok(None);
        }
        Err(error) => return Err(error).context("inspect candidate for activation receipt"),
    }
    #[cfg(target_os = "linux")]
    if receipt.state == "committed" {
        use std::os::unix::fs::MetadataExt;
        let process = PathBuf::from(format!("/proc/{}", receipt.agent_pid));
        let process_metadata = match fs::metadata(&process) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!(
                    "level=info event=activation_receipt_stale stage=receipt_validation error_code=agent_process_missing agent_pid={} activation={}",
                    receipt.agent_pid, receipt.activation_id
                );
                // Ignore this observation without deleting a concurrently
                // published replacement receipt from the new agent.
                return Ok(None);
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspect SD-WAN agent process {}", receipt.agent_pid))
            }
        };
        let owner = fs::symlink_metadata(state_dir).context("inspect SD-WAN state owner")?;
        if process_metadata.uid() != owner.uid() {
            bail!("SD-WAN activation receipt process owner does not match the state owner")
        }
    }
    #[cfg(unix)]
    if receipt.state == "committed"
        && unsafe { nix::libc::kill(receipt.agent_pid as nix::libc::pid_t, 0) } != 0
    {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(nix::libc::ESRCH) {
            return Ok(None);
        }
        if error.raw_os_error() != Some(nix::libc::EPERM) {
            return Err(error).context("verify SD-WAN agent process is alive");
        }
    }
    let descriptor = candidate_descriptor(state_dir)?
        .context("SD-WAN activation receipt has no matching candidate")?;
    if descriptor.activation_id != receipt.activation_id
        || descriptor.projection_generation != receipt.generation
    {
        bail!("SD-WAN activation receipt does not match the candidate")
    }
    if (receipt.state == "committed" && receipt.error_code.is_some())
        || (receipt.state == "rejected"
            && receipt
                .error_code
                .as_deref()
                .is_none_or(|value| value.is_empty() || value.len() > 80 || !value.is_ascii()))
    {
        bail!("SD-WAN activation receipt result is invalid")
    }
    if receipt.state == "committed" && !receipt_core_is_current(&receipt)? {
        eprintln!("level=info event=activation_receipt_stale code=core_commit_proof_unavailable module=cloud_activation action=wait_current_core_proof activation={}", receipt.activation_id);
        return Ok(None);
    }
    if receipt.state == "committed"
        && descriptor.grant_expires_at_unix != 0
        && descriptor.grant_expires_at_unix <= unix_now()?
    {
        return Ok(None);
    }
    Ok(Some(ActivationOutcome {
        receipt,
        descriptor,
    }))
}

fn receipt_core_is_current(receipt: &ActivationReadyReceipt) -> Result<bool> {
    let Some(proof) = receipt.core_proof.as_ref() else {
        return Ok(false);
    };
    if receipt.schema_version != 2
        || proof.pid == 0
        || proof.pid > i32::MAX as u32
        || !proof.status_path.is_absolute()
    {
        return Ok(false);
    }
    validate_hex(
        &proof.readiness_token_sha256,
        32,
        "Core receipt token digest",
    )?;
    #[cfg(unix)]
    if unsafe { nix::libc::kill(proof.pid as nix::libc::pid_t, 0) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(nix::libc::ESRCH) {
            return Ok(false);
        }
        return Err(error).context("verify receipt Core process is alive");
    }
    #[cfg(target_os = "linux")]
    {
        let stat = match fs::read_to_string(format!("/proc/{}/stat", proof.pid)) {
            Ok(stat) => stat,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error).context("inspect receipt Core process identity"),
        };
        let fields = stat
            .rsplit_once(')')
            .map(|(_, fields)| fields.split_whitespace().collect::<Vec<_>>());
        if fields
            .as_ref()
            .and_then(|fields| fields.first())
            .is_none_or(|state| matches!(*state, "Z" | "X" | "x"))
        {
            return Ok(false);
        }
        let actual_start = fields
            .as_ref()
            .and_then(|fields| fields.get(19))
            .and_then(|value| value.parse::<u64>().ok());
        if proof.process_start_ticks.is_none() || proof.process_start_ticks != actual_start {
            return Ok(false);
        }
    }
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(&proof.status_path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("open committed Core status proof"),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_PROFILE_BYTES
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.uid() != nix::unistd::geteuid().as_raw()
    {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    file.take(MAX_PROFILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PROFILE_BYTES {
        return Ok(false);
    }
    let status: serde_json::Value = serde_json::from_slice(&bytes)?;
    let policy_generation = status["policy_generation"]
        .as_u64()
        .filter(|value| *value != 0)
        .or_else(|| status["generation"].as_u64());
    let token_matches = status["readiness_token"].as_str().is_some_and(|token| {
        format!("{:x}", Sha256::digest(token.as_bytes())) == proof.readiness_token_sha256
    });
    let lifecycle_is_committed = status["lifecycle"] == "active"
        || (status["lifecycle"] == "starting"
            && status["inbound_listener_ready"] == true
            && status["inbound_listener_configured"] == true);
    Ok(status["schema_version"] == 3
        && status["pid"] == proof.pid
        && policy_generation == Some(receipt.generation)
        && token_matches
        && lifecycle_is_committed)
}

fn promote_committed_activation(state_dir: &Path, activation: &ActivationOutcome) -> Result<()> {
    let candidate_target = fs::read_link(state_dir.join("candidate"))
        .context("read SD-WAN candidate pointer before promotion")?;
    if candidate_target != Path::new(&activation.receipt.candidate_target) {
        bail!("SD-WAN candidate changed before activation promotion")
    }
    let proof = ActiveActivationProof {
        schema_version: 1,
        activation_id: activation.receipt.activation_id.clone(),
        candidate_target: activation.receipt.candidate_target.clone(),
        projection_generation: activation.receipt.generation,
        delivery_etag: activation.descriptor.delivery_etag.clone(),
        agent_pid: activation.receipt.agent_pid,
        state: "committed".into(),
        committed_at_unix: unix_now()?,
    };
    let activation_directory = state_dir.join(&candidate_target);
    let metadata = fs::symlink_metadata(&activation_directory)
        .context("inspect committed activation directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("committed activation directory must be a real directory")
    }
    publish_pointer(state_dir, "active", candidate_target)?;
    atomic_json(&state_dir.join("active-activation-v1.json"), &proof, 0o600)
}

fn remove_candidate_if_matches(state_dir: &Path, activation: &ActivationOutcome) -> Result<()> {
    let candidate = state_dir.join("candidate");
    match fs::read_link(&candidate) {
        Ok(target) if target == Path::new(&activation.receipt.candidate_target) => {
            fs::remove_file(&candidate).context("remove rejected SD-WAN candidate")?;
            File::open(state_dir)
                .and_then(|directory| directory.sync_all())
                .context("sync rejected SD-WAN candidate removal")?;
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect rejected SD-WAN candidate"),
    }
    Ok(())
}

fn report_activation_status(
    client: &SyncClient,
    cloud: &Url,
    activation: &ActivationOutcome,
    state: &str,
    error_code: Option<&str>,
) -> Result<bool> {
    let response = client
        .send(
            client
                .put(endpoint(cloud, "auth/v1/runtime/configuration/status")?)
                .header(IF_MATCH, &activation.descriptor.delivery_etag)
                .json(&ConfigurationStatus {
                    projection_publication_id: activation.descriptor.projection_publication_id,
                    projection_content_hash: &activation.descriptor.projection_content_hash,
                    state,
                    error_code,
                }),
        )
        .context("report SD-WAN activation status")?;
    if response.status() == StatusCode::CONFLICT {
        return Ok(false);
    }
    if response.status() != StatusCode::NO_CONTENT {
        bail!(
            "Cloud rejected SD-WAN activation status with HTTP {}",
            response.status()
        )
    }
    Ok(true)
}

fn clear_activation_ready_receipt(state_dir: &Path) -> Result<()> {
    let path = state_dir.join("activation-ready-v1.json");
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                bail!("SD-WAN activation receipt must be a regular file")
            }
            fs::remove_file(&path).context("remove committed SD-WAN activation receipt")?;
            File::open(state_dir)
                .and_then(|directory| directory.sync_all())
                .context("sync removed SD-WAN activation receipt")?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect SD-WAN activation receipt"),
    }
    Ok(())
}

fn request_local_activation_withdrawal(state_dir: &Path) -> Result<()> {
    let pointer_target = |name: &str| -> Result<Option<String>> {
        let path = state_dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => Ok(Some(
                fs::read_link(&path)
                    .with_context(|| format!("read Runtime {name} pointer"))?
                    .to_string_lossy()
                    .into_owned(),
            )),
            Ok(_) => bail!("Runtime {name} pointer must be a symbolic link"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("inspect Runtime {name} pointer")),
        }
    };
    let active_target = pointer_target("active")?;
    let candidate_target = pointer_target("candidate")?;
    let marker = state_dir.join("withdrawal-request-v1.json");
    let marker_exists = match fs::symlink_metadata(&marker) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => true,
        Ok(_) => bail!("Runtime withdrawal request must be a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).context("inspect Runtime withdrawal request"),
    };
    let proof_exists = match fs::symlink_metadata(state_dir.join("active-activation-v1.json")) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => true,
        Ok(_) => bail!("Runtime active activation proof must be a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).context("inspect Runtime active activation proof"),
    };
    if active_target.is_none() && candidate_target.is_none() && !proof_exists {
        return Ok(());
    }
    if marker_exists && candidate_target.is_none() {
        return Ok(());
    }
    atomic_json(
        &marker,
        &ActivationWithdrawalRequest {
            schema_version: 1,
            requested_at_unix: unix_now()?,
            active_target,
            candidate_target,
            reason: "cloud_configuration_withdrawn",
        },
        0o600,
    )?;
    // Removing the candidate tells the bound agent to roll back its committed
    // routes. Keep active and its proof until Runtime confirms cleanup.
    remove_state_pointer(state_dir, "candidate")?;
    File::open(state_dir)
        .and_then(|directory| directory.sync_all())
        .context("sync requested Runtime activation withdrawal")
}

fn remove_state_pointer(state_dir: &Path, name: &str) -> Result<()> {
    let path = state_dir.join(name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if !metadata.file_type().is_symlink() {
                bail!("Runtime {name} pointer must be a symbolic link")
            }
            fs::remove_file(&path).with_context(|| format!("withdraw Runtime {name} pointer"))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("inspect Runtime {name} pointer")),
    }
    Ok(())
}

fn report_configuration_status(
    client: &SyncClient,
    cloud: &Url,
    configuration: &RuntimeConfiguration,
    etag: &str,
    state: &str,
    error_code: Option<&str>,
) -> Result<()> {
    report_configuration_status_fields(
        client,
        cloud,
        configuration.projection_publication_id,
        &configuration.projection_content_hash,
        etag,
        state,
        error_code,
    )
}

fn report_configuration_status_fields(
    client: &SyncClient,
    cloud: &Url,
    projection_publication_id: Uuid,
    projection_content_hash: &str,
    etag: &str,
    state: &str,
    error_code: Option<&str>,
) -> Result<()> {
    let response = client
        .send(
            client
                .put(endpoint(cloud, "auth/v1/runtime/configuration/status")?)
                .header(IF_MATCH, etag)
                .json(&ConfigurationStatus {
                    projection_publication_id,
                    projection_content_hash,
                    state,
                    error_code,
                }),
        )
        .context("report Runtime configuration status")?;
    if response.status() != StatusCode::NO_CONTENT {
        bail!(
            "Cloud rejected Runtime configuration status with HTTP {}",
            response.status()
        )
    }
    Ok(())
}

fn verify_control_with_core(
    state_dir: &Path,
    requested_core: Option<&Path>,
    configuration: &RuntimeConfiguration,
    identity: &DeviceIdentity,
    segment: &[u8],
    projection: &[u8],
    control: Option<&SyncControl>,
) -> Result<()> {
    let core = resolve_core(requested_core)?;
    let verification = state_dir.join(format!(".verify.{}", Uuid::new_v4()));
    ensure_private_directory(&verification)?;
    let result = (|| {
        let segment_path = verification.join("segment.snapshot");
        let projection_path = verification.join("site.projection");
        atomic_bytes(&segment_path, segment, 0o600)?;
        atomic_bytes(&projection_path, projection, 0o600)?;
        let report = run_core_control_verification(
            &core,
            configuration,
            &segment_path,
            &projection_path,
            control,
        )?;
        validate_verified_report(&report, configuration, identity)
    })();
    let cleanup = fs::remove_dir_all(&verification).context("remove Core verification staging");
    result.and(cleanup)
}

fn run_core_control_verification(
    core: &Path,
    configuration: &RuntimeConfiguration,
    segment_path: &Path,
    projection_path: &Path,
    control: Option<&SyncControl>,
) -> Result<VerifiedControlReport> {
    let output = command_probe::output_controlled(
        ProcessCommand::new(core)
            .args(["client", "sdwan", "verify-control", "--segment-snapshot"])
            .arg(segment_path)
            .arg("--site-projection")
            .arg(projection_path)
            .arg("--route-signing-public-key")
            .arg(&configuration.route_signing_public_key)
            .arg("--route-signing-key-id")
            .arg(&configuration.route_signing_key_id),
        64 * 1024,
        CORE_PROBE_TIMEOUT,
        control,
    )
    .context("run Candy Core signed-control verification")?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        bail!(
            "Candy Core rejected signed SD-WAN control: {}",
            detail.chars().take(1024).collect::<String>()
        )
    }
    if output.stdout.is_empty() || output.stdout.len() > 64 * 1024 {
        bail!("Candy Core returned an invalid signed-control report")
    }
    serde_json::from_slice(&output.stdout).context("parse Candy Core verification report")
}

fn verify_compatibility_with_core(
    state_dir: &Path,
    requested_core: Option<&Path>,
    configuration: &RuntimeConfiguration,
    identity: &DeviceIdentity,
    decoded: &[DecodedCompatibilityGeneration],
    control: Option<&SyncControl>,
) -> Result<()> {
    if decoded.is_empty() {
        return Ok(());
    }
    let core = resolve_core(requested_core)?;
    let verification = state_dir.join(format!(".verify-compatibility.{}", Uuid::new_v4()));
    ensure_private_directory(&verification)?;
    let result = (|| {
        for (generation, decoded_generation) in
            configuration.compatibility_generations.iter().zip(decoded)
        {
            if generation.segment_generation != decoded_generation.segment_generation {
                bail!("decoded compatibility generation does not match its manifest")
            }
            let generation_directory = verification.join(generation.segment_generation.to_string());
            ensure_private_directory(&generation_directory)?;
            let segment_path = generation_directory.join("segment.snapshot");
            atomic_bytes(&segment_path, &decoded_generation.segment, 0o600)?;
            for (entry, envelope) in generation
                .peer_projection_catalog
                .iter()
                .zip(&decoded_generation.peer_projections)
            {
                let projection_path = generation_directory.join(format!(
                    "{}-{}.projection",
                    entry.projection_id.simple(),
                    entry.projection_generation
                ));
                atomic_bytes(&projection_path, envelope, 0o600)?;
                let report = run_core_control_verification(
                    &core,
                    configuration,
                    &segment_path,
                    &projection_path,
                    control,
                )?;
                validate_compatibility_report(&report, configuration, generation, entry, identity)?;
            }
        }
        Ok(())
    })();
    let cleanup =
        fs::remove_dir_all(&verification).context("remove compatibility verification staging");
    result.and(cleanup)
}

fn render_core_control_config(
    directory: &Path,
    configuration: &RuntimeConfiguration,
    peers: &[(&DiscoveredCandidate, u64, &Path)],
) -> Result<String> {
    let path = |name: &str| -> Result<String> {
        Ok(serde_json::to_string(
            directory
                .join(name)
                .to_str()
                .context("Runtime generation path is not UTF-8")?,
        )?)
    };
    let mut output = String::new();
    use std::fmt::Write as _;
    writeln!(&mut output, "schema_version = 1")?;
    writeln!(
        &mut output,
        "segment_snapshot = {}",
        path("segment.snapshot")?
    )?;
    writeln!(
        &mut output,
        "site_projection = {}",
        path("site.projection")?
    )?;
    writeln!(
        &mut output,
        "route_signing_public_key = {}",
        serde_json::to_string(&configuration.route_signing_public_key)?
    )?;
    writeln!(
        &mut output,
        "route_signing_key_id = {}",
        serde_json::to_string(&configuration.route_signing_key_id)?
    )?;
    writeln!(&mut output, "underlay_exclusions_locked = true")?;
    writeln!(&mut output, "local_preflight_passed = true")?;
    for key in &configuration.grant_verification_keys {
        writeln!(&mut output, "\n[[grant_verification_keys]]")?;
        writeln!(
            &mut output,
            "key_id = {}",
            serde_json::to_string(&key.key_id)?
        )?;
        writeln!(
            &mut output,
            "public_key = {}",
            serde_json::to_string(&key.ed25519_public_key)?
        )?;
        writeln!(
            &mut output,
            "issuer_id = {}",
            serde_json::to_string(&key.issuer_id.simple().to_string())?
        )?;
        writeln!(
            &mut output,
            "environment_id = {}",
            serde_json::to_string(&key.environment_id.simple().to_string())?
        )?;
    }
    for (candidate, tunnel_id, transport) in peers {
        writeln!(&mut output, "\n[[peers]]")?;
        writeln!(
            &mut output,
            "candidate_id = {}",
            serde_json::to_string(&candidate.candidate_id)?
        )?;
        writeln!(&mut output, "tunnel_id = {tunnel_id}")?;
        writeln!(
            &mut output,
            "transport_config = {}",
            serde_json::to_string(
                transport
                    .to_str()
                    .context("transport config path is not UTF-8")?
            )?
        )?;
    }
    Ok(output)
}

fn discover_control_with_core(
    state_dir: &Path,
    requested_core: Option<&Path>,
    configuration: &RuntimeConfiguration,
    identity: &DeviceIdentity,
    segment: &[u8],
    projection: &[u8],
    control: Option<&SyncControl>,
) -> Result<DiscoveredControlReport> {
    let core = resolve_core(requested_core)?;
    let staging = state_dir.join(format!(".discover.{}", Uuid::new_v4()));
    ensure_private_directory(&staging)?;
    let result = (|| {
        atomic_bytes(&staging.join("segment.snapshot"), segment, 0o600)?;
        atomic_bytes(&staging.join("site.projection"), projection, 0o600)?;
        let config = render_core_control_config(&staging, configuration, &[])?;
        let config_path = staging.join("core.toml");
        atomic_bytes(&config_path, config.as_bytes(), 0o600)?;
        let output = command_probe::output_controlled(
            ProcessCommand::new(&core)
                .args(["client", "sdwan", "discover-control", "--config"])
                .arg(&config_path),
            1024 * 1024,
            CORE_PROBE_TIMEOUT,
            control,
        )
        .context("run Candy Core signed-control discovery")?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            bail!(
                "Candy Core rejected SD-WAN control discovery: {}",
                detail.chars().take(1024).collect::<String>()
            )
        }
        if output.stdout.is_empty() || output.stdout.len() > 1024 * 1024 {
            bail!("Candy Core returned an invalid control discovery report")
        }
        let report: DiscoveredControlReport = serde_json::from_slice(&output.stdout)
            .context("parse Candy Core control discovery report")?;
        validate_discovered_control(&report, configuration, identity)?;
        Ok(report)
    })();
    let cleanup = fs::remove_dir_all(&staging).context("remove Core discovery staging");
    match (result, cleanup) {
        (Ok(report), Ok(())) => Ok(report),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
    }
}

fn validate_discovered_control(
    report: &DiscoveredControlReport,
    configuration: &RuntimeConfiguration,
    identity: &DeviceIdentity,
) -> Result<()> {
    let uuid_hex = |value: Uuid| value.simple().to_string();
    if report.schema_version != 1
        || !report.ok
        || identity.tenant_id.map(uuid_hex).as_deref() != Some(report.tenant_id.as_str())
        || report.segment_id != uuid_hex(configuration.segment_id)
        || identity.site_id.map(uuid_hex).as_deref() != Some(report.site_id.as_str())
        || report.attachment_id != uuid_hex(configuration.attachment_id)
        || report.device_id != uuid_hex(identity.device_id)
        || report.device_key_id != uuid_hex(identity.device_key_id)
        || report.segment_generation != configuration.segment_generation
        || report.projection_generation != configuration.projection_generation
        || report.route_policy.policy_id != uuid_hex(configuration.projection_id)
        || report.route_policy.generation != configuration.projection_generation
        || report.route_policy.content_hash != configuration.projection_content_hash
        || !(20_000..=20_999).contains(&report.netd.table_id)
        || report.netd.max_inner_mtu < 576
        || report.netd.local_prefixes.len() > 65_536
        || report.netd.remote_routes.len() > 65_536
        || report.netd.underlay_ipv4_exclusions.len() > 512
        || report.outbound_candidates.len() > 256
        || report.inbound_expected.len() > 256
    {
        bail!("Candy Core discovery report is not bound to the Cloud delivery")
    }
    report
        .netd
        .overlay_router_ipv4
        .parse::<std::net::Ipv4Addr>()
        .context("Core discovery returned an invalid overlay router address")?;
    for candidate in &report.outbound_candidates {
        validate_discovered_candidate(candidate, configuration)?;
    }
    for inbound in &report.inbound_expected {
        validate_hex(&inbound.candidate_id, 16, "inbound candidate id")?;
        validate_hex(&inbound.peer_attachment_id, 16, "inbound attachment id")?;
        validate_hex(&inbound.node_pool_id, 16, "inbound node pool id")?;
        validate_hex(&inbound.transport_node_id, 16, "inbound transport node id")?;
        validate_hex(
            &inbound.transport_node_key_id,
            16,
            "inbound transport node key id",
        )?;
        validate_hex(&inbound.server_cert_sha256, 32, "inbound certificate pin")?;
        inbound.endpoint.parse::<SocketAddr>()?;
        if inbound.server_name.is_empty()
            || inbound.server_name.len() > 253
            || !matches!(
                inbound.transport_preset.as_str(),
                "current" | "bbr_v1" | "aggressive"
            )
            || inbound.authorization_generation == 0
        {
            bail!("Core discovery returned an invalid inbound expectation")
        }
    }
    Ok(())
}

fn validate_discovered_candidate(
    candidate: &DiscoveredCandidate,
    _configuration: &RuntimeConfiguration,
) -> Result<()> {
    validate_hex(&candidate.candidate_id, 16, "candidate id")?;
    validate_hex(&candidate.peer_site_id, 16, "peer Site id")?;
    validate_hex(&candidate.peer_attachment_id, 16, "peer attachment id")?;
    validate_hex(&candidate.node_pool_id, 16, "node pool id")?;
    validate_hex(&candidate.transport_node_id, 16, "transport node id")?;
    validate_hex(
        &candidate.transport_node_key_id,
        16,
        "transport node key id",
    )?;
    validate_hex(&candidate.server_cert_sha256, 32, "server certificate pin")?;
    candidate.endpoint.parse::<SocketAddr>()?;
    if !matches!(candidate.kind.as_str(), "direct" | "relay") {
        bail!(
            "Core discovery returned invalid outbound candidate kind: {}",
            candidate.kind
        )
    }
    if candidate.server_name.is_empty() || candidate.server_name.len() > 253 {
        bail!("Core discovery returned invalid outbound candidate server_name")
    }
    if !matches!(
        candidate.transport_preset.as_str(),
        "current" | "bbr_v1" | "aggressive"
    ) {
        bail!(
            "Core discovery returned unsupported outbound transport preset: {}",
            candidate.transport_preset
        )
    }
    // The candidate authorization is the signed path-resource policy carried
    // inside the Site projection. It is intentionally not compared with the
    // current or peer projection IDs: those are different namespaces. Core
    // has already verified the signed projection and its candidate policy.
    validate_hex(&candidate.authorization.policy_id, 16, "outbound policy id")?;
    if candidate.authorization.generation == 0 {
        bail!("Core discovery returned an outbound candidate with zero policy generation")
    }
    validate_hex(
        &candidate.authorization.content_hash,
        32,
        "outbound policy content hash",
    )?;
    Ok(())
}

fn parse_hex_uuid(value: &str, label: &str) -> Result<Uuid> {
    validate_hex(value, 16, label)?;
    Uuid::parse_str(value).with_context(|| format!("parse {label}"))
}

fn verify_grant_with_core(
    core: &Path,
    grant_path: &Path,
    subject: &grant::GrantSubject,
    keys: &[RuntimeGrantVerificationKey],
    control: Option<&SyncControl>,
) -> Result<grant::VerifiedGrantReport> {
    let mut attempted = 0_usize;
    let mut rejection_details = Vec::new();
    for key in keys {
        attempted += 1;
        let output = command_probe::output_controlled(
            ProcessCommand::new(core)
                .args(["client", "sdwan", "verify-grant", "--grant"])
                .arg(grant_path)
                .args(["--public-key", &key.ed25519_public_key])
                .args(["--key-id", &key.key_id])
                .args(["--issuer-id", &key.issuer_id.to_string()])
                .args(["--environment-id", &key.environment_id.to_string()])
                .args(["--tenant-id", &subject.tenant_id.to_string()])
                .args(["--device-id", &subject.device_id.to_string()])
                .args(["--device-key-id", &subject.device_key_id.to_string()])
                .args(["--node-pool-id", &subject.node_pool_id.to_string()])
                .args(["--projection-id", &subject.projection_id.to_string()])
                .args([
                    "--projection-generation",
                    &subject.projection_generation.to_string(),
                ])
                .args([
                    "--projection-content-hash",
                    &subject.projection_content_hash,
                ]),
            64 * 1024,
            CORE_PROBE_TIMEOUT,
            control,
        )
        .context("run Candy Core Grant verification")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            rejection_details.push(format!(
                "key_id={} status={} error={}",
                key.key_id,
                output.status,
                if detail.is_empty() {
                    "no Core diagnostic"
                } else {
                    detail
                }
            ));
            continue;
        }
        if output.stdout.is_empty() || output.stdout.len() > 64 * 1024 {
            bail!("Candy Core returned an invalid Grant verification report")
        }
        return serde_json::from_slice(&output.stdout)
            .context("parse Candy Core Grant verification report");
    }
    bail!(
        "Candy Core rejected the Grant against all {attempted} trusted signing keys: {}",
        rejection_details.join("; ")
    )
}

fn resolve_grants(
    state_dir: &Path,
    core: &Path,
    client: &SyncClient,
    cloud: &Url,
    identity: &DeviceIdentity,
    configuration: &RuntimeConfiguration,
    discovery: &DiscoveredControlReport,
) -> Result<Vec<(grant::GrantSubject, grant::CachedGrant)>> {
    let tenant_id = identity.tenant_id.context("Cloud identity has no tenant")?;
    let mut pools = discovery
        .outbound_candidates
        .iter()
        .map(|candidate| parse_hex_uuid(&candidate.node_pool_id, "node pool id"))
        .collect::<Result<Vec<_>>>()?;
    pools.sort_unstable();
    pools.dedup();
    if !pools.is_empty() && configuration.grant_verification_keys.is_empty() {
        bail!("outbound SD-WAN candidates require Grant verification keys")
    }
    let store = grant::GrantStore::new(state_dir);
    let grant_endpoint = endpoint(cloud, "auth/v1/access-grants")?;
    let mut resolved = Vec::with_capacity(pools.len());
    for node_pool_id in pools {
        let subject = grant::GrantSubject {
            node_pool_id,
            tenant_id,
            device_id: identity.device_id,
            device_key_id: identity.device_key_id,
            projection_id: configuration.projection_id,
            projection_generation: configuration.projection_generation,
            projection_content_hash: configuration.projection_content_hash.clone(),
        };
        let outcome = store.refresh_current(
            &subject,
            |request| grant::fetch_from_cloud(client, grant_endpoint.clone(), request),
            |path| {
                verify_grant_with_core(
                    core,
                    path,
                    &subject,
                    &configuration.grant_verification_keys,
                    client.control.as_ref(),
                )
            },
        )?;
        if let grant::RefreshOutcome::RetainedAfterTransientFailure { error, .. } = &outcome {
            eprintln!(
                "level=warn event=sdwan_grant_refresh_retained node_pool_id={} error={error:#}",
                node_pool_id
            );
        }
        resolved.push((subject, outcome.grant().clone()));
    }
    Ok(resolved)
}

fn resolve_core(requested_core: Option<&Path>) -> Result<PathBuf> {
    let core = requested_core
        .map(Path::to_path_buf)
        .or_else(|| {
            [
                PathBuf::from("/usr/lib/candy/cores/current/candy-core"),
                PathBuf::from("/opt/candy/cores/current/candy-core"),
            ]
            .into_iter()
            .find(|candidate| candidate.exists())
        })
        .context("Candy Core is not installed; signed SD-WAN state was not activated")?;
    let metadata = fs::metadata(&core).context("inspect active Candy Core")?;
    if !metadata.is_file() {
        bail!("active Candy Core is not a regular file")
    }
    Ok(core)
}

fn validate_verified_report(
    report: &VerifiedControlReport,
    configuration: &RuntimeConfiguration,
    identity: &DeviceIdentity,
) -> Result<()> {
    let uuid_hex = |value: Uuid| value.simple().to_string();
    if report.schema_version != 1
        || !report.ok
        || identity.tenant_id.map(uuid_hex).as_deref() != Some(report.tenant_id.as_str())
        || report.segment_id != uuid_hex(configuration.segment_id)
        || identity.site_id.map(uuid_hex).as_deref() != Some(report.site_id.as_str())
        || report.attachment_id != uuid_hex(configuration.attachment_id)
        || report.projection_id != uuid_hex(configuration.projection_id)
        || report.device_id != uuid_hex(identity.device_id)
        || report.device_key_id != uuid_hex(identity.device_key_id)
        || report.segment_generation != configuration.segment_generation
        || report.projection_generation != configuration.projection_generation
        || report.projection_content_hash != configuration.projection_content_hash
    {
        bail!("Candy Core verification report does not match the authenticated Cloud profile")
    }
    Ok(())
}

fn validate_compatibility_report(
    report: &VerifiedControlReport,
    configuration: &RuntimeConfiguration,
    generation: &RuntimeCompatibilityGeneration,
    projection: &RuntimePeerProjection,
    identity: &DeviceIdentity,
) -> Result<()> {
    let uuid_hex = |value: Uuid| value.simple().to_string();
    let now = unix_now()?;
    validate_hex(&report.device_id, 16, "compatibility projection device id")?;
    validate_hex(
        &report.device_key_id,
        16,
        "compatibility projection device key id",
    )?;
    if report.device_id.bytes().all(|byte| byte == b'0')
        || report.device_key_id.bytes().all(|byte| byte == b'0')
    {
        bail!("compatibility projection has an invalid device identity")
    }
    if report.schema_version != 1
        || !report.ok
        || identity.tenant_id.map(uuid_hex).as_deref() != Some(report.tenant_id.as_str())
        || report.segment_id != uuid_hex(configuration.segment_id)
        || report.segment_generation != generation.segment_generation
        || report.segment_content_hash.as_deref() != Some(generation.segment_content_hash.as_str())
        || !signed_compatibility_window_is_valid(
            now,
            report.segment_not_before,
            report.segment_stale_until,
        )
        || report.projection_id != uuid_hex(projection.projection_id)
        || report.projection_generation != projection.projection_generation
        || report.projection_content_hash != projection.projection_content_hash
        || !signed_compatibility_window_is_valid(
            now,
            report.projection_not_before,
            report.projection_stale_until,
        )
        || report.device_id == uuid_hex(identity.device_id)
        || report.device_key_id == uuid_hex(identity.device_key_id)
    {
        bail!("Candy Core compatibility report does not match the authenticated retained peer catalog")
    }
    Ok(())
}

fn signed_compatibility_window_is_valid(
    now: u64,
    not_before: Option<u64>,
    stale_until: Option<u64>,
) -> bool {
    matches!(
        (not_before, stale_until),
        (Some(not_before), Some(stale_until))
            if not_before > 0 && not_before <= now && now <= stale_until
    )
}

fn validate_identity(identity: &DeviceIdentity) -> Result<()> {
    if identity.schema_version != 1
        || identity.organization_id.is_nil()
        || identity.tenant_id.is_some_and(|value| value.is_nil())
        || identity.site_id.is_some_and(|value| value.is_nil())
        || identity
            .display_name
            .as_deref()
            .is_some_and(|value| value.trim().is_empty() || value.len() > 200)
        || identity.device_id.is_nil()
        || identity.device_key_id.is_nil()
        || identity.not_after.trim().is_empty()
        || identity.not_after.len() > 64
    {
        bail!("invalid local Cloud device identity")
    }
    Ok(())
}

fn validate_runtime_profile(profile: &RuntimeProfile, identity: &DeviceIdentity) -> Result<()> {
    let valid_name = |value: &str| !value.trim().is_empty() && value.len() <= 200;
    let mut peer_ids = HashSet::new();
    let valid_peers = profile.peer_sites.len() <= 4096
        && profile.peer_sites.iter().all(|peer| {
            !peer.site_id.is_nil() && valid_name(&peer.site_name) && peer_ids.insert(peer.site_id)
        });
    if profile.organization_id != identity.organization_id
        || Some(profile.tenant_id) != identity.tenant_id
        || profile.device_id != identity.device_id
        || profile.device_key_id != identity.device_key_id
        || profile.organization_id.is_nil()
        || profile.tenant_id.is_nil()
        || profile.device_id.is_nil()
        || profile.device_key_id.is_nil()
        || !valid_name(&profile.organization_name)
        || !valid_name(&profile.tenant_name)
        || !valid_name(&profile.device_name)
        || profile.site_id.is_some_and(|value| value.is_nil())
        || profile.segment_id.is_some_and(|value| value.is_nil())
        || profile.attachment_id.is_some_and(|value| value.is_nil())
        || profile
            .site_name
            .as_deref()
            .is_some_and(|value| !valid_name(value))
        || profile
            .segment_name
            .as_deref()
            .is_some_and(|value| !valid_name(value))
        || profile.site_id.is_some() != profile.site_name.is_some()
        || profile.segment_id.is_some() != profile.segment_name.is_some()
        || profile.site_id.is_some() != profile.attachment_id.is_some()
        || !valid_peers
    {
        bail!("Cloud Runtime profile does not match the authenticated device identity")
    }
    Ok(())
}

fn validate_configuration(value: &RuntimeConfiguration, identity: &DeviceIdentity) -> Result<()> {
    if value.schema_version != 1
        || !matches!(value.activation_phase.as_str(), "prepare" | "commit")
        || value.projection_publication_id.is_nil()
        || value.projection_id.is_nil()
        || value.segment_id.is_nil()
        || value.attachment_id.is_nil()
        || value.segment_generation == 0
        || value.projection_generation == 0
        || value.route_signing_key_id.is_empty()
        || value.route_signing_key_id.len() > 64
        || !value.route_signing_key_id.is_ascii()
        || value.peer_projection_catalog.len() > 4096
        || value.grant_verification_keys.len() > 8
    {
        bail!("Cloud Runtime configuration metadata is invalid")
    }
    validate_hex(
        &value.projection_content_hash,
        32,
        "projection content hash",
    )?;
    validate_hex(
        &value.route_signing_public_key,
        32,
        "route signing public key",
    )?;
    validate_catalog(&value.peer_projection_catalog)?;
    validate_compatibility_generations(value)?;
    validate_grant_verification_keys(&value.grant_verification_keys)?;
    if identity.tenant_id.is_none() || identity.site_id.is_none() {
        bail!("local Cloud identity has no assigned tenant or Site")
    }
    Ok(())
}

fn validate_cloud(value: &str) -> Result<Url> {
    let cloud = Url::parse(value).context("parse Cloud address")?;
    if cloud.scheme() != "https"
        || cloud.host_str().is_none()
        || !cloud.username().is_empty()
        || cloud.password().is_some()
        || cloud.query().is_some()
        || cloud.fragment().is_some()
    {
        bail!("Cloud address must be an absolute https:// URL without credentials")
    }
    Ok(cloud)
}

fn endpoint(cloud: &Url, path: &str) -> Result<Url> {
    Url::parse(&format!(
        "{}/{}",
        cloud.as_str().trim_end_matches('/'),
        path
    ))
    .context("construct Cloud Runtime endpoint")
}

fn build_client(
    identity_dir: &Path,
    ca_certificate: Option<&Path>,
    cloud: &Url,
    cloud_endpoints: &[SocketAddr],
) -> Result<SyncClient> {
    let identity_pem = read_bounded(&identity_dir.join("device-mtls.pem"), 512 * 1024)?;
    let identity =
        reqwest::Identity::from_pem(&identity_pem).context("parse device mTLS identity")?;
    let mut builder = Client::builder()
        .identity(identity)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(35))
        .https_only(true)
        .user_agent(concat!("candy-cloud-sync/", env!("CARGO_PKG_VERSION")));
    if cloud
        .host_str()
        .is_some_and(|host| host.parse::<std::net::IpAddr>().is_err())
    {
        builder = builder.resolve_to_addrs(
            cloud.host_str().context("Cloud URL has no host")?,
            cloud_endpoints,
        );
    }
    if let Some(path) = ca_certificate {
        let certificate = reqwest::Certificate::from_pem(&read_bounded(path, 512 * 1024)?)
            .context("parse Cloud CA certificate")?;
        builder = builder.add_root_certificate(certificate);
    }
    Ok(SyncClient {
        inner: builder.build().context("build Cloud Runtime client")?,
        control: None,
    })
}

fn bounded_response(response: Response, maximum: u64) -> Result<Vec<u8>> {
    if response.content_length().is_some_and(|size| size > maximum) {
        bail!("Cloud Runtime response exceeds {maximum} bytes")
    }
    let mut bytes = Vec::new();
    response
        .take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)
        .context("read bounded Cloud Runtime response")?;
    if bytes.is_empty() || bytes.len() as u64 > maximum {
        bail!("Cloud Runtime response size is invalid")
    }
    Ok(bytes)
}

fn require_content_type(response: &Response, expected: &str) -> Result<()> {
    let value = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if value.split(';').next().map(str::trim) != Some(expected) {
        bail!("Cloud Runtime response has an unexpected media type")
    }
    Ok(())
}

fn required_etag(response: &Response) -> Result<String> {
    let value = response
        .headers()
        .get(ETAG)
        .and_then(|value| value.to_str().ok())
        .context("Cloud Runtime response is missing an ETag")?
        .to_owned();
    validate_etag(&value)?;
    Ok(value)
}

fn validate_etag(value: &str) -> Result<()> {
    let digest = value
        .strip_prefix("\"sha256-")
        .and_then(|value| value.strip_suffix('"'))
        .context("invalid Runtime configuration ETag")?;
    validate_hex(digest, 32, "Runtime configuration ETag")
}

fn validate_hex(value: &str, bytes: usize, label: &str) -> Result<()> {
    if value.len() != bytes * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} must be canonical lowercase hexadecimal")
    }
    Ok(())
}

fn decode_envelope(value: &str, label: &str) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .with_context(|| format!("decode {label}"))?;
    if bytes.is_empty() || bytes.len() > MAX_ROUTE_ENVELOPE_BYTES {
        bail!("{label} size is invalid")
    }
    Ok(bytes)
}

fn decode_peer_projections(catalog: &[RuntimePeerProjection]) -> Result<Vec<Vec<u8>>> {
    catalog
        .iter()
        .map(|projection| decode_envelope(&projection.site_projection, "peer Site projection"))
        .collect()
}

fn decode_compatibility_generations(
    generations: &[RuntimeCompatibilityGeneration],
) -> Result<Vec<DecodedCompatibilityGeneration>> {
    generations
        .iter()
        .map(|generation| {
            Ok(DecodedCompatibilityGeneration {
                segment_generation: generation.segment_generation,
                segment: decode_envelope(
                    &generation.segment_snapshot,
                    "compatibility segment snapshot",
                )?,
                peer_projections: decode_peer_projections(&generation.peer_projection_catalog)?,
            })
        })
        .collect()
}

fn validate_catalog(catalog: &[RuntimePeerProjection]) -> Result<()> {
    let mut previous: Option<(Uuid, u64)> = None;
    for projection in catalog {
        if projection.projection_id.is_nil() || projection.projection_generation == 0 {
            bail!("Peer projection catalog contains an invalid identity")
        }
        validate_hex(
            &projection.projection_content_hash,
            32,
            "Peer projection content hash",
        )?;
        let current = (projection.projection_id, projection.projection_generation);
        if previous.is_some_and(|value| value >= current) {
            bail!("Peer projection catalog is not strictly ordered")
        }
        previous = Some(current);
    }
    Ok(())
}

fn validate_compatibility_generations(configuration: &RuntimeConfiguration) -> Result<()> {
    if configuration.peer_projection_catalog.len() > MAX_COMPATIBILITY_PROJECTIONS
        || configuration.compatibility_generations.len() > MAX_COMPATIBILITY_GENERATIONS
    {
        bail!("Cloud Runtime configuration contains too many compatibility generations")
    }
    let mut previous_generation = 0;
    let mut retained_peers = HashSet::new();
    for generation in &configuration.compatibility_generations {
        if generation.segment_generation <= previous_generation
            || generation.segment_generation >= configuration.segment_generation
            || generation.peer_projection_catalog.is_empty()
            || generation.peer_projection_catalog.len() > MAX_COMPATIBILITY_PROJECTIONS
        {
            bail!("Cloud Runtime compatibility generation must be a non-empty strictly ordered older signed catalog")
        }
        validate_hex(
            &generation.segment_content_hash,
            32,
            "compatibility segment content hash",
        )?;
        if generation
            .segment_content_hash
            .bytes()
            .all(|byte| byte == b'0')
        {
            bail!("compatibility segment content hash must not be zero")
        }
        validate_catalog(&generation.peer_projection_catalog)?;
        previous_generation = generation.segment_generation;
        for peer in &generation.peer_projection_catalog {
            if peer.projection_id == configuration.projection_id
                || !retained_peers.insert(peer.projection_id)
            {
                bail!("Cloud Runtime compatibility catalogs repeat a retained peer identity")
            }
        }
        if retained_peers.len() > MAX_COMPATIBILITY_PROJECTIONS
            || configuration.peer_projection_catalog.len() + retained_peers.len()
                > MAX_COMPATIBILITY_PROJECTIONS * 2
        {
            bail!("Cloud Runtime current and retained catalogs exceed total signed-policy capacity")
        }
    }
    Ok(())
}

fn validate_grant_verification_keys(keys: &[RuntimeGrantVerificationKey]) -> Result<()> {
    let mut previous: Option<&str> = None;
    for key in keys {
        if key.key_id.is_empty()
            || key.key_id.len() > 64
            || !key.key_id.is_ascii()
            || previous.is_some_and(|value| value >= key.key_id.as_str())
            || key.issuer_id.is_nil()
            || key.environment_id.is_nil()
        {
            bail!("Grant verification key set is invalid or not strictly ordered")
        }
        validate_hex(&key.ed25519_public_key, 32, "Grant verification public key")?;
        previous = Some(&key.key_id);
    }
    Ok(())
}

fn configuration_objects_digest(
    segment: &[u8],
    projection: &[u8],
    catalog: &[RuntimePeerProjection],
    peer_projections: &[Vec<u8>],
    compatibility: &[RuntimeCompatibilityGeneration],
    decoded_compatibility: &[DecodedCompatibilityGeneration],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"candy/runtime-configuration-v1\0");
    digest.update((segment.len() as u64).to_be_bytes());
    digest.update(segment);
    digest.update((projection.len() as u64).to_be_bytes());
    digest.update(projection);
    digest.update((catalog.len() as u64).to_be_bytes());
    for (entry, envelope) in catalog.iter().zip(peer_projections) {
        digest.update(entry.projection_id.as_bytes());
        digest.update(entry.projection_generation.to_be_bytes());
        digest.update(decode_hex_32(&entry.projection_content_hash).expect("validated catalog"));
        digest.update((envelope.len() as u64).to_be_bytes());
        digest.update(envelope);
    }
    digest.update((compatibility.len() as u64).to_be_bytes());
    for (generation, decoded) in compatibility.iter().zip(decoded_compatibility) {
        digest.update(generation.segment_generation.to_be_bytes());
        digest.update(
            decode_hex_32(&generation.segment_content_hash)
                .expect("validated compatibility generation"),
        );
        digest.update((decoded.segment.len() as u64).to_be_bytes());
        digest.update(&decoded.segment);
        digest.update((generation.peer_projection_catalog.len() as u64).to_be_bytes());
        for (entry, envelope) in generation
            .peer_projection_catalog
            .iter()
            .zip(&decoded.peer_projections)
        {
            digest.update(entry.projection_id.as_bytes());
            digest.update(entry.projection_generation.to_be_bytes());
            digest.update(
                decode_hex_32(&entry.projection_content_hash)
                    .expect("validated compatibility catalog"),
            );
            digest.update((envelope.len() as u64).to_be_bytes());
            digest.update(envelope);
        }
    }
    digest.finalize().into()
}

fn configuration_delivery_digest(
    configuration: &RuntimeConfiguration,
    signed_objects_hash: &[u8; 32],
) -> Result<String> {
    let mut digest = Sha256::new();
    digest.update(b"candy/runtime-delivery-v1\0");
    digest.update(signed_objects_hash);
    digest.update(configuration.activation_phase.as_bytes());
    digest.update((configuration.route_signing_key_id.len() as u64).to_be_bytes());
    digest.update(configuration.route_signing_key_id.as_bytes());
    digest.update(decode_hex_32(&configuration.route_signing_public_key)?);
    digest.update((configuration.grant_verification_keys.len() as u64).to_be_bytes());
    for key in &configuration.grant_verification_keys {
        digest.update((key.key_id.len() as u64).to_be_bytes());
        digest.update(key.key_id.as_bytes());
        digest.update(decode_hex_32(&key.ed25519_public_key)?);
        digest.update(key.issuer_id.as_bytes());
        digest.update(key.environment_id.as_bytes());
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn decode_hex_32(value: &str) -> Result<[u8; 32]> {
    validate_hex(value, 32, "32-byte value")?;
    let mut output = [0_u8; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    Ok(output)
}

fn stable_tunnel_id(candidate_id: &str) -> Result<u64> {
    let candidate = decode_hex(candidate_id, 16, "candidate id")?;
    let mut digest = Sha256::new();
    digest.update(b"candy/runtime-tunnel-id-v1\0");
    digest.update(candidate);
    let bytes: [u8; 8] = digest.finalize()[..8].try_into().unwrap();
    // TOML integers are signed 64-bit values even though the wire tunnel id is
    // unsigned. Keep generated ids in the shared positive domain so every
    // candidate can be represented by both client and server configurations.
    let value = u64::from_be_bytes(bytes) & (i64::MAX as u64);
    Ok(if value == 0 { 1 } else { value })
}

fn decode_hex(value: &str, bytes: usize, label: &str) -> Result<Vec<u8>> {
    validate_hex(value, bytes, label)?;
    (0..bytes)
        .map(|index| {
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .with_context(|| format!("decode {label}"))
        })
        .collect()
}

fn usable_cloud_endpoint(address: &SocketAddr) -> bool {
    !address.ip().is_unspecified() && !address.ip().is_multicast() && address.port() != 0
}

fn validate_cached_cloud_endpoints(
    cache: CloudEndpointCache,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>> {
    if cache.schema_version != 1
        || cache.host != host
        || cache.port != port
        || cache.updated_at_unix == 0
        || cache.addresses.is_empty()
        || cache.addresses.len() > MAX_CLOUD_ENDPOINTS
        || cache
            .addresses
            .iter()
            .any(|address| address.port() != port || !usable_cloud_endpoint(address))
    {
        bail!("cached Cloud API endpoints do not match the authenticated Cloud address")
    }
    let mut addresses = cache.addresses;
    addresses.sort();
    addresses.dedup();
    Ok(addresses)
}

fn resolve_cloud_endpoints(state_dir: &Path, cloud: &Url) -> Result<Vec<SocketAddr>> {
    resolve_cloud_endpoints_with(state_dir, cloud, |host, port| {
        (host, port).to_socket_addrs().map(|resolved| {
            resolved
                .filter(usable_cloud_endpoint)
                .take(MAX_CLOUD_ENDPOINTS + 1)
                .collect()
        })
    })
}

fn resolve_cloud_endpoints_with(
    state_dir: &Path,
    cloud: &Url,
    resolve: impl FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>>,
) -> Result<Vec<SocketAddr>> {
    let host = cloud.host_str().context("Cloud URL has no host")?;
    let port = cloud
        .port_or_known_default()
        .context("Cloud URL has no known port")?;
    let resolution = resolve(host, port);
    let mut addresses = resolution
        .as_ref()
        .map(|resolved| {
            resolved
                .iter()
                .copied()
                .filter(usable_cloud_endpoint)
                .take(MAX_CLOUD_ENDPOINTS + 1)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    addresses.sort();
    addresses.dedup();
    if !addresses.is_empty() && addresses.len() <= MAX_CLOUD_ENDPOINTS {
        atomic_json(
            &state_dir.join(CLOUD_ENDPOINT_CACHE),
            &CloudEndpointCache {
                schema_version: 1,
                host: host.to_owned(),
                port,
                addresses: addresses.clone(),
                updated_at_unix: unix_now()?,
            },
            0o600,
        )?;
        return Ok(addresses);
    }
    let cache_path = state_dir.join(CLOUD_ENDPOINT_CACHE);
    let cache = read_bounded_json(&cache_path, MAX_PROFILE_BYTES).with_context(|| {
        format!(
            "resolve authenticated Cloud API host and read fallback cache {}",
            cache_path.display()
        )
    })?;
    validate_cached_cloud_endpoints(cache, host, port).with_context(|| {
        resolution
            .err()
            .map(|error| format!("system DNS resolution failed: {error}"))
            .unwrap_or_else(|| "system DNS returned no usable Cloud API endpoint".into())
    })
}

fn cloud_ipv4_exclusions(cloud_endpoints: &[SocketAddr]) -> Result<Vec<String>> {
    let mut addresses = cloud_endpoints
        .iter()
        .filter_map(|address| match address {
            SocketAddr::V4(value) if usable_cloud_endpoint(address) => {
                Some(format!("{}/32", value.ip()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    addresses.sort();
    addresses.dedup();
    if addresses.is_empty() {
        bail!("authenticated Cloud API host has no usable IPv4 address for netd exclusion")
    }
    Ok(addresses)
}

fn activation_grants(
    grants: &[(grant::GrantSubject, grant::CachedGrant)],
) -> Result<Vec<(ActivationGrantManifest, Vec<u8>)>> {
    let mut output = Vec::with_capacity(grants.len());
    for (subject, cached) in grants {
        let raw = URL_SAFE_NO_PAD
            .decode(cached.access_grant())
            .context("decode verified Cloud Grant for activation")?;
        if raw.is_empty() || raw.len() > 8 * 1024 {
            bail!("verified Cloud Grant has an invalid activation size")
        }
        let grant_sha256 = format!("{:x}", Sha256::digest(&raw));
        output.push((
            ActivationGrantManifest {
                node_pool_id: subject.node_pool_id,
                grant_id: cached.grant_id(),
                grant_sha256,
                refresh_after_unix: cached.refresh_after_unix(),
                expires_at_unix: cached.expires_at_unix(),
            },
            raw,
        ));
    }
    output.sort_by_key(|(manifest, _)| manifest.node_pool_id);
    Ok(output)
}

fn activation_digest(
    delivery_digest: &str,
    grants: &[(ActivationGrantManifest, Vec<u8>)],
) -> Result<String> {
    let mut digest = Sha256::new();
    digest.update(b"candy/runtime-activation-v1\0");
    digest.update(decode_hex_32(delivery_digest)?);
    digest.update((grants.len() as u64).to_be_bytes());
    for (manifest, raw) in grants {
        digest.update(manifest.node_pool_id.as_bytes());
        digest.update(manifest.grant_id.as_bytes());
        digest.update(Sha256::digest(raw));
        digest.update(manifest.refresh_after_unix.to_be_bytes());
        digest.update(manifest.expires_at_unix.to_be_bytes());
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn render_transport_config(
    candidate: &DiscoveredCandidate,
    identity: &DeviceIdentity,
    grant_path: &Path,
    signing_key_path: &Path,
) -> Result<String> {
    let quote = |value: &str| serde_json::to_string(value).map_err(Into::into);
    let path = |value: &Path| -> Result<String> {
        quote(
            value
                .to_str()
                .context("activation transport path is not UTF-8")?,
        )
    };
    // Discovery uses the signed protocol vocabulary; the Core TOML schema
    // uses kebab-case. Translate explicitly rather than copying wire values.
    let core_preset = match candidate.transport_preset.as_str() {
        "current" => "current",
        "bbr_v1" => "bbr-v1",
        "aggressive" => "aggressive",
        other => bail!("unsupported discovered transport preset: {other}"),
    };
    Ok(format!(
        "server = {}\nserver_name = {}\nserver_pin = {}\nkey_id = {}\nsecret = \"\"\nauth_profile = \"cloud_grant_v1\"\n\n[cloud_auth]\ngrant_envelope_path = {}\ndevice_signing_key_path = {}\n\n[transport]\nprofile = \"linux\"\ncongestion = \"candy-bbr\"\ncandy_bbr_preset = {}\nautomatic_bbr_fallback = false\n",
        quote(&candidate.endpoint)?,
        quote(&candidate.server_name)?,
        quote(&format!("sha256:{}", candidate.server_cert_sha256))?,
        quote(&identity.device_key_id.to_string())?,
        path(grant_path)?,
        path(signing_key_path)?,
        quote(core_preset)?,
    ))
}

fn server_configuration_digest(args: &Args) -> Result<Option<String>> {
    let Some(server) = args.server_config.as_deref() else {
        return Ok(None);
    };
    let mut hash = Sha256::new();
    hash.update(Sha256::digest(read_bounded(
        server,
        MAX_CONFIGURATION_BYTES,
    )?));
    if let Some(proxy) = args.proxy_config.as_deref() {
        hash.update(Sha256::digest(read_bounded(
            proxy,
            MAX_CONFIGURATION_BYTES,
        )?));
    }
    Ok(Some(format!("{:x}", hash.finalize())))
}

fn unified_proxy_users(seed: &toml_edit::DocumentMut, path: &Path) -> Result<toml_edit::Item> {
    use std::os::unix::fs::MetadataExt;
    use std::str::FromStr;
    let metadata = fs::symlink_metadata(path)
        .context("stage=proxy_config_open error_code=proxy_config_metadata_failed")?;
    anyhow::ensure!(
        metadata.is_file()
            && metadata.mode() & 0o027 == 0
            && (metadata.uid() == 0 || metadata.uid() == nix::unistd::geteuid().as_raw()),
        "stage=proxy_config_permissions error_code=proxy_config_insecure_permissions"
    );
    let bytes = read_bounded(path, MAX_CONFIGURATION_BYTES)?;
    let text = std::str::from_utf8(&bytes)
        .context("stage=proxy_config_parse error_code=invalid_proxy_encoding")?;
    let proxy = toml_edit::DocumentMut::from_str(text)
        .map_err(|_| anyhow::anyhow!("stage=proxy_config_parse error_code=invalid_proxy_toml"))?;
    anyhow::ensure!(
        !proxy.contains_key("sdwan") && !proxy.contains_key("cloud_auth"),
        "stage=proxy_isolation error_code=proxy_managed_auth_forbidden"
    );
    anyhow::ensure!(
        proxy
            .get("users")
            .and_then(|v| v.as_array_of_tables())
            .is_some_and(|v| !v.is_empty()),
        "stage=proxy_isolation error_code=proxy_users_missing"
    );
    // One QUIC endpoint has one transport policy. Only users may differ.
    let seed_values: std::collections::BTreeMap<String, serde_json::Value> =
        toml_edit::de::from_str(&seed.to_string()).map_err(|_| {
            anyhow::anyhow!("stage=server_config_parse error_code=invalid_server_toml")
        })?;
    let proxy_values: std::collections::BTreeMap<String, serde_json::Value> =
        toml_edit::de::from_str(text).map_err(|_| {
            anyhow::anyhow!("stage=proxy_config_parse error_code=invalid_proxy_toml")
        })?;
    let keys = seed
        .iter()
        .chain(proxy.iter())
        .map(|(key, _)| key)
        .collect::<std::collections::BTreeSet<_>>();
    for key in keys {
        if key == "users" {
            continue;
        }
        anyhow::ensure!(seed_values.get(key) == proxy_values.get(key),
            "stage=proxy_listener_validation error_code=unified_listener_config_mismatch field={key}");
    }
    Ok(proxy["users"].clone())
}

#[allow(clippy::too_many_arguments)]
fn render_server_activation_config(
    ordinary_config: &Path,
    proxy_config: Option<&Path>,
    configuration: &RuntimeConfiguration,
    segment_path: &Path,
    local_projection_path: &Path,
    peer_projection_paths: &[PathBuf],
    compatibility_generations: &[ServerCompatibilityGenerationPaths],
    outbound_peers: &[ServerOutboundPeerActivation],
) -> Result<String> {
    if configuration.grant_verification_keys.is_empty() {
        bail!("server activation requires at least one scoped Grant verification key")
    }
    let text = String::from_utf8(read_bounded(ordinary_config, MAX_CONFIGURATION_BYTES)?)
        .context("ordinary Candy Server config is not UTF-8")?;
    render_signed_server_catalog(
        &text,
        proxy_config,
        configuration,
        segment_path,
        local_projection_path,
        peer_projection_paths,
        compatibility_generations,
        outbound_peers,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_signed_server_catalog(
    text: &str,
    proxy_config: Option<&Path>,
    configuration: &RuntimeConfiguration,
    segment_path: &Path,
    local_projection_path: &Path,
    peer_projection_paths: &[PathBuf],
    compatibility_generations: &[ServerCompatibilityGenerationPaths],
    outbound_peers: &[ServerOutboundPeerActivation],
) -> Result<String> {
    use std::str::FromStr;
    use toml_edit::{value, Array, ArrayOfTables, DocumentMut, Item, Table};
    let mut document = DocumentMut::from_str(text).context("parse ordinary Candy Server TOML")?;
    if document.as_table().contains_key("cloud_auth") {
        bail!("ordinary Candy Server config already defines cloud_auth")
    }
    if document.as_table().contains_key("sdwan") {
        bail!("ordinary Candy Server config already defines sdwan")
    }
    // Only listener/TLS/transport settings are inherited. SD-WAN and its
    // Cloud-authorized Proxy traffic must never inherit standalone PSK users.
    document.as_table_mut().remove("users");
    // Only explicit operator opt-in enables ordinary auth on the shared
    // listener. The local activation is private (0600), never Cloud input.
    if let Some(proxy) = proxy_config {
        document["users"] = unified_proxy_users(&document, proxy)?;
    }

    let path = |value: &Path| -> Result<String> {
        Ok(value
            .to_str()
            .context("server activation path is not UTF-8")?
            .to_owned())
    };

    let mut cloud_auth = Table::new();
    cloud_auth.insert("enabled", value(true));
    let mut verification_keys = ArrayOfTables::new();
    for key in &configuration.grant_verification_keys {
        let mut entry = Table::new();
        entry.insert("key_id", value(&key.key_id));
        entry.insert("public_key", value(&key.ed25519_public_key));
        entry.insert("issuer_id", value(key.issuer_id.simple().to_string()));
        entry.insert(
            "environment_id",
            value(key.environment_id.simple().to_string()),
        );
        verification_keys.push(entry);
    }
    cloud_auth.insert("verification_keys", Item::ArrayOfTables(verification_keys));
    document["cloud_auth"] = Item::Table(cloud_auth);

    let mut peers = Array::new();
    for peer in peer_projection_paths {
        peers.push(path(peer)?);
    }
    let mut sdwan = Table::new();
    sdwan.insert("enabled", value(true));
    sdwan.insert("segment_snapshot", value(path(segment_path)?));
    sdwan.insert("peer_projections", value(peers));
    sdwan.insert("local_projection", value(path(local_projection_path)?));
    sdwan.insert(
        "route_signing_public_key",
        value(&configuration.route_signing_public_key),
    );
    let mut compatibility = ArrayOfTables::new();
    for generation in compatibility_generations {
        let mut entry = Table::new();
        entry.insert(
            "segment_generation",
            value(i64::try_from(generation.segment_generation)?),
        );
        entry.insert(
            "segment_snapshot",
            value(path(&generation.segment_snapshot)?),
        );
        let mut peer_projections = Array::new();
        for projection in &generation.peer_projections {
            peer_projections.push(path(projection)?);
        }
        entry.insert("peer_projections", value(peer_projections));
        compatibility.push(entry);
    }
    if !compatibility.is_empty() {
        sdwan.insert(
            "compatibility_generations",
            Item::ArrayOfTables(compatibility),
        );
    }
    let mut outbound = ArrayOfTables::new();
    for peer in outbound_peers {
        let mut entry = Table::new();
        entry.insert("candidate_id", value(&peer.candidate_id));
        entry.insert("tunnel_id", value(i64::try_from(peer.tunnel_id)?));
        entry.insert("transport_config", value(path(&peer.transport_config)?));
        outbound.push(entry);
    }
    sdwan.insert("outbound_peers", Item::ArrayOfTables(outbound));
    document["sdwan"] = Item::Table(sdwan);
    Ok(document.to_string())
}

fn server_compatibility_paths(
    parent: &Path,
    catalogs: &[RuntimeCompatibilityGeneration],
) -> Vec<ServerCompatibilityGenerationPaths> {
    catalogs
        .iter()
        .map(|catalog| {
            let directory = parent
                .join("compatibility-generations")
                .join(compatibility_directory_name(catalog.segment_generation));
            ServerCompatibilityGenerationPaths {
                segment_generation: catalog.segment_generation,
                segment_snapshot: directory.join("segment.snapshot"),
                peer_projections: catalog
                    .peer_projection_catalog
                    .iter()
                    .map(|entry| {
                        directory.join("peer-projections").join(format!(
                            "{}-{}.projection",
                            entry.projection_id.simple(),
                            entry.projection_generation
                        ))
                    })
                    .collect(),
            }
        })
        .collect()
}

fn build_netd_declaration(
    discovery: &DiscoveredControlReport,
    cloud_endpoints: &[SocketAddr],
) -> Result<NetdDeclaration> {
    let mut routes = discovery
        .netd
        .local_prefixes
        .iter()
        .map(|prefix| NetdRoute {
            prefix: prefix.clone(),
            kind: "local",
        })
        .chain(discovery.netd.remote_routes.iter().map(|route| NetdRoute {
            prefix: route.destination.clone(),
            kind: match route.kind.as_str() {
                "remote-egress" => "remote-egress",
                "remote-egress-gateway" => "remote-egress-gateway",
                _ => "remote",
            },
        }))
        .collect::<Vec<_>>();
    routes.sort_by(|left, right| {
        netd_prefix_sort_key(&left.prefix)
            .cmp(&netd_prefix_sort_key(&right.prefix))
            .then(left.kind.cmp(right.kind))
    });
    let mut exclusions = BTreeMap::<String, &'static str>::new();
    for prefix in &discovery.netd.underlay_ipv4_exclusions {
        exclusions.insert(prefix.clone(), "hub-endpoint");
    }
    for prefix in cloud_ipv4_exclusions(cloud_endpoints)? {
        exclusions.insert(prefix, "cloud-api");
    }
    let mut exclusions = exclusions
        .into_iter()
        .map(|(prefix, kind)| NetdExclusion { prefix, kind })
        .collect::<Vec<_>>();
    // candy-netd-proto validates declarations in canonical numeric IPv4 order.
    // A lexical String/BTreeMap order puts `104.x` before `47.x`, which is
    // rejected even though both prefixes are otherwise valid. Keep the wire
    // declaration deterministic and aligned with the shared protocol order.
    exclusions.sort_by(|left, right| {
        netd_prefix_sort_key(&left.prefix)
            .cmp(&netd_prefix_sort_key(&right.prefix))
            .then(left.kind.cmp(right.kind))
    });
    Ok(NetdDeclaration {
        table_id: discovery.netd.table_id,
        overlay_router_ipv4: discovery.netd.overlay_router_ipv4.clone(),
        effective_mtu: discovery.netd.max_inner_mtu,
        routes,
        exclusions,
        firewall: NetdFirewall {
            allow_forward: true,
            clamp_tcp_mss: true,
            require_ipv4_forwarding: true,
            manage_rp_filter: true,
        },
    })
}

fn netd_prefix_sort_key(prefix: &str) -> (u32, u8) {
    let Some((address, length)) = prefix.split_once('/') else {
        return (u32::MAX, u8::MAX);
    };
    let Ok(address) = address.parse::<Ipv4Addr>() else {
        return (u32::MAX, u8::MAX);
    };
    let Ok(length) = length.parse::<u8>() else {
        return (u32::MAX, u8::MAX);
    };
    (u32::from(address), length)
}

// The signed inbound closure is independent of the static listener/TLS template.
// Reuse the server verifier rather than constructing peer rights from local routes.
fn render_client_activation_control(
    staging: &Path,
    directory: &Path,
    configuration: &RuntimeConfiguration,
    peers: &[(&DiscoveredCandidate, u64, &Path)],
) -> Result<String> {
    let mut control = render_core_control_config(directory, configuration, peers)?;
    if configuration.peer_projection_catalog.is_empty() {
        return Ok(control);
    }
    let projections = configuration
        .peer_projection_catalog
        .iter()
        .map(|entry| {
            directory.join("peer-projections").join(format!(
                "{}-{}.projection",
                entry.projection_id.simple(),
                entry.projection_generation
            ))
        })
        .collect::<Vec<_>>();
    let outbound = peers
        .iter()
        .map(
            |(candidate, tunnel_id, path)| ServerOutboundPeerActivation {
                candidate_id: candidate.candidate_id.clone(),
                tunnel_id: *tunnel_id,
                transport_config: path.to_path_buf(),
            },
        )
        .collect::<Vec<_>>();
    let inbound = render_signed_server_catalog(
        "listen = \"127.0.0.1:1\"\n",
        None,
        configuration,
        &directory.join("segment.snapshot"),
        &directory.join("site.projection"),
        &projections,
        &server_compatibility_paths(directory, &configuration.compatibility_generations),
        &outbound,
    )?;
    atomic_bytes(&staging.join("inbound.toml"), inbound.as_bytes(), 0o600)?;
    // Insert at the root before any TOML tables.
    control.insert_str(
        0,
        &format!(
            "inbound_server_config = {}\n",
            serde_json::to_string(
                directory
                    .join("inbound.toml")
                    .to_str()
                    .context("inbound path not UTF-8")?
            )?
        ),
    );
    Ok(control)
}

#[allow(clippy::too_many_arguments)]
fn publish_client_activation(
    state_dir: &Path,
    identity_dir: &Path,
    core: &Path,
    cloud_endpoints: &[SocketAddr],
    etag: &str,
    delivery_digest: &str,
    configuration: &RuntimeConfiguration,
    identity: &DeviceIdentity,
    segment: &[u8],
    projection: &[u8],
    peer_projections: &[Vec<u8>],
    compatibility_generations: &[DecodedCompatibilityGeneration],
    discovery: &DiscoveredControlReport,
    grants: &[(grant::GrantSubject, grant::CachedGrant)],
    control: Option<&SyncControl>,
) -> Result<String> {
    checkpoint(control)?;
    let grants = activation_grants(grants)?;
    let declaration = build_netd_declaration(discovery, cloud_endpoints)?;
    let declaration_bytes = serde_json::to_vec(&declaration)?;
    let mut activation_hash = Sha256::new();
    activation_hash.update(b"candy/runtime-client-activation-v2\0");
    activation_hash.update(decode_hex_32(&activation_digest(
        delivery_digest,
        &grants,
    )?)?);
    activation_hash.update(Sha256::digest(&declaration_bytes));
    let activation_id = format!("{:x}", activation_hash.finalize());
    let activations = state_dir.join("activations");
    ensure_private_directory(&activations)?;
    let generation = activations.join(&activation_id);
    if !generation.exists() {
        let staging = activations.join(format!(".{activation_id}.{}.tmp", Uuid::new_v4()));
        ensure_private_directory(&staging)?;
        let result = (|| {
            atomic_bytes(&staging.join("segment.snapshot"), segment, 0o600)?;
            atomic_bytes(&staging.join("site.projection"), projection, 0o600)?;
            let staged_peers = staging.join("peer-projections");
            ensure_private_directory(&staged_peers)?;
            for (entry, envelope) in configuration
                .peer_projection_catalog
                .iter()
                .zip(peer_projections)
            {
                let name = format!(
                    "{}-{}.projection",
                    entry.projection_id.simple(),
                    entry.projection_generation
                );
                atomic_bytes(&staged_peers.join(name), envelope, 0o600)?;
            }
            write_compatibility_directories(
                &staging,
                &configuration.compatibility_generations,
                compatibility_generations,
                0o600,
                0o700,
            )?;
            let key_pem = String::from_utf8(read_bounded(
                &identity_dir.join("operational-key.pem"),
                MAX_PROFILE_BYTES,
            )?)
            .context("operational private key PEM is not UTF-8")?;
            let signing_key = SigningKey::from_pkcs8_pem(&key_pem)
                .context("decode operational private key for SD-WAN activation")?;
            let signing_key_path = staging.join("device-signing-key.raw");
            atomic_bytes(&signing_key_path, &signing_key.to_bytes(), 0o600)?;

            let grant_directory = staging.join("grants");
            let transport_directory = staging.join("transports");
            ensure_private_directory(&grant_directory)?;
            ensure_private_directory(&transport_directory)?;
            let mut grant_paths = BTreeMap::new();
            for (manifest, raw) in &grants {
                let path =
                    grant_directory.join(format!("{}.grant", manifest.node_pool_id.simple()));
                atomic_bytes(&path, raw, 0o600)?;
                grant_paths.insert(manifest.node_pool_id, path);
            }
            let mut peer_configs = Vec::with_capacity(discovery.outbound_candidates.len());
            for candidate in &discovery.outbound_candidates {
                let pool = parse_hex_uuid(&candidate.node_pool_id, "node pool id")?;
                let grant_path = grant_paths
                    .get(&pool)
                    .context("outbound candidate has no verified Grant")?;
                let transport_path =
                    transport_directory.join(format!("{}.toml", candidate.candidate_id));
                let transport =
                    render_transport_config(candidate, identity, grant_path, &signing_key_path)?;
                atomic_bytes(&transport_path, transport.as_bytes(), 0o600)?;
                peer_configs.push((
                    candidate,
                    stable_tunnel_id(&candidate.candidate_id)?,
                    transport_path,
                ));
            }
            let peers = peer_configs
                .iter()
                .map(|(candidate, tunnel_id, path)| (*candidate, *tunnel_id, path.as_path()))
                .collect::<Vec<_>>();
            let core_config =
                render_client_activation_control(&staging, &staging, configuration, &peers)?;
            let core_config_path = staging.join("core.toml");
            atomic_bytes(&core_config_path, core_config.as_bytes(), 0o600)?;
            let output = command_probe::output_controlled(
                ProcessCommand::new(core)
                    .args(["client", "sdwan", "compile-control", "--config"])
                    .arg(&core_config_path),
                4 * 1024 * 1024,
                CORE_PROBE_TIMEOUT,
                control,
            )
            .context("compile final Candy Core SD-WAN activation")?;
            if !output.status.success() {
                bail!(
                    "Candy Core rejected final SD-WAN activation: {}",
                    String::from_utf8_lossy(&output.stderr)
                        .chars()
                        .take(1024)
                        .collect::<String>()
                )
            }
            let final_signing_key_path = generation.join("device-signing-key.raw");
            let final_grant_directory = generation.join("grants");
            let final_transport_directory = generation.join("transports");
            let mut final_peers = Vec::with_capacity(discovery.outbound_candidates.len());
            for candidate in &discovery.outbound_candidates {
                let pool = parse_hex_uuid(&candidate.node_pool_id, "node pool id")?;
                let final_grant_path =
                    final_grant_directory.join(format!("{}.grant", pool.simple()));
                let staged_transport_path =
                    transport_directory.join(format!("{}.toml", candidate.candidate_id));
                let final_transport_path =
                    final_transport_directory.join(format!("{}.toml", candidate.candidate_id));
                let transport = render_transport_config(
                    candidate,
                    identity,
                    &final_grant_path,
                    &final_signing_key_path,
                )?;
                atomic_bytes(&staged_transport_path, transport.as_bytes(), 0o600)?;
                final_peers.push((
                    candidate,
                    stable_tunnel_id(&candidate.candidate_id)?,
                    final_transport_path,
                ));
            }
            let final_peer_refs = final_peers
                .iter()
                .map(|(candidate, tunnel_id, path)| (*candidate, *tunnel_id, path.as_path()))
                .collect::<Vec<_>>();
            let final_core_config = render_client_activation_control(
                &staging,
                &generation,
                configuration,
                &final_peer_refs,
            )?;
            atomic_bytes(&core_config_path, final_core_config.as_bytes(), 0o600)?;
            atomic_bytes(&staging.join("declaration.json"), &declaration_bytes, 0o600)?;
            atomic_json(
                &staging.join("grants-v1.json"),
                &grants.iter().map(|v| &v.0).collect::<Vec<_>>(),
                0o600,
            )?;
            let refresh_after = grants
                .iter()
                .map(|value| value.0.refresh_after_unix)
                .min()
                .unwrap_or(0);
            let expires_at = grants
                .iter()
                .map(|value| value.0.expires_at_unix)
                .min()
                .unwrap_or(0);
            atomic_json(
                &staging.join("activation-v1.json"),
                &ActivationDescriptor {
                    schema_version: 1,
                    activation_id: activation_id.clone(),
                    delivery_etag: etag.to_owned(),
                    delivery_sha256: delivery_digest.to_owned(),
                    projection_publication_id: configuration.projection_publication_id,
                    projection_content_hash: configuration.projection_content_hash.clone(),
                    segment_generation: configuration.segment_generation,
                    projection_generation: configuration.projection_generation,
                    core_role: "client_sdwan".to_owned(),
                    core_config: "core.toml".to_owned(),
                    netd_declaration: "declaration.json".to_owned(),
                    grant_refresh_after_unix: refresh_after,
                    grant_expires_at_unix: expires_at,
                },
                0o600,
            )?;
            File::open(&staging).and_then(|directory| directory.sync_all())?;
            fs::rename(&staging, &generation).context("publish immutable SD-WAN activation")?;
            File::open(&activations).and_then(|directory| directory.sync_all())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        result?;
    }
    checkpoint(control)?;
    publish_pointer(
        state_dir,
        "candidate",
        Path::new("activations").join(&activation_id),
    )?;
    Ok(activation_id)
}

#[allow(clippy::too_many_arguments)]
fn publish_server_activation(
    state_dir: &Path,
    identity_dir: &Path,
    core: &Path,
    ordinary_config: &Path,
    proxy_config: Option<&Path>,
    cloud_endpoints: &[SocketAddr],
    etag: &str,
    delivery_digest: &str,
    configuration: &RuntimeConfiguration,
    identity: &DeviceIdentity,
    segment: &[u8],
    projection: &[u8],
    peer_projections: &[Vec<u8>],
    compatibility_generations: &[DecodedCompatibilityGeneration],
    discovery: &DiscoveredControlReport,
    resolved_grants: &[(grant::GrantSubject, grant::CachedGrant)],
    control: Option<&SyncControl>,
) -> Result<String> {
    checkpoint(control)?;
    if peer_projections.len() > 256 {
        bail!("server activation allows at most 256 authenticated peer projections")
    }
    if peer_projections.is_empty()
        && discovery.inbound_expected.is_empty()
        && discovery.outbound_candidates.is_empty()
    {
        bail!("server activation requires an inbound or outbound signed peer")
    }
    let grants = activation_grants(resolved_grants)?;
    let declaration = build_netd_declaration(discovery, cloud_endpoints)?;
    let declaration_bytes = serde_json::to_vec(&declaration)?;
    let ordinary = read_bounded(ordinary_config, MAX_CONFIGURATION_BYTES)?;
    let mut activation_hash = Sha256::new();
    activation_hash.update(b"candy/runtime-server-activation-v4\0");
    activation_hash.update(decode_hex_32(&activation_digest(
        delivery_digest,
        &grants,
    )?)?);
    activation_hash.update(Sha256::digest(&declaration_bytes));
    activation_hash.update(Sha256::digest(&ordinary));
    if let Some(proxy) = proxy_config {
        activation_hash.update(Sha256::digest(read_bounded(
            proxy,
            MAX_CONFIGURATION_BYTES,
        )?));
    }
    let activation_id = format!("{:x}", activation_hash.finalize());
    let activations = state_dir.join("activations");
    ensure_private_directory(&activations)?;
    let generation = activations.join(&activation_id);
    if !generation.exists() {
        let staging = activations.join(format!(".{activation_id}.{}.tmp", Uuid::new_v4()));
        ensure_private_directory(&staging)?;
        let result = (|| {
            let staged_segment = staging.join("segment.snapshot");
            let staged_local = staging.join("site.projection");
            atomic_bytes(&staged_segment, segment, 0o600)?;
            atomic_bytes(&staged_local, projection, 0o600)?;

            let key_pem = String::from_utf8(read_bounded(
                &identity_dir.join("operational-key.pem"),
                MAX_PROFILE_BYTES,
            )?)
            .context("operational private key PEM is not UTF-8")?;
            let signing_key = SigningKey::from_pkcs8_pem(&key_pem)
                .context("decode operational private key for Server SD-WAN activation")?;
            let staged_signing_key = staging.join("device-signing-key.raw");
            atomic_bytes(&staged_signing_key, &signing_key.to_bytes(), 0o600)?;

            let staged_grants = staging.join("grants");
            let staged_transports = staging.join("transports");
            ensure_private_directory(&staged_grants)?;
            ensure_private_directory(&staged_transports)?;
            let mut staged_grant_paths = BTreeMap::new();
            for (manifest, raw) in &grants {
                let path = staged_grants.join(format!("{}.grant", manifest.node_pool_id.simple()));
                atomic_bytes(&path, raw, 0o600)?;
                staged_grant_paths.insert(manifest.node_pool_id, path);
            }
            let mut staged_outbound = Vec::with_capacity(discovery.outbound_candidates.len());
            for candidate in &discovery.outbound_candidates {
                let pool = parse_hex_uuid(&candidate.node_pool_id, "node pool id")?;
                let grant_path = staged_grant_paths
                    .get(&pool)
                    .context("Server outbound candidate has no verified Grant")?;
                let transport_path =
                    staged_transports.join(format!("{}.toml", candidate.candidate_id));
                let transport =
                    render_transport_config(candidate, identity, grant_path, &staged_signing_key)?;
                atomic_bytes(&transport_path, transport.as_bytes(), 0o600)?;
                staged_outbound.push(ServerOutboundPeerActivation {
                    candidate_id: candidate.candidate_id.clone(),
                    tunnel_id: stable_tunnel_id(&candidate.candidate_id)?,
                    transport_config: transport_path,
                });
            }
            let staged_peers = staging.join("peer-projections");
            ensure_private_directory(&staged_peers)?;
            let mut staged_peer_paths = Vec::with_capacity(peer_projections.len());
            let mut final_peer_paths = Vec::with_capacity(peer_projections.len());
            for (entry, envelope) in configuration
                .peer_projection_catalog
                .iter()
                .zip(peer_projections)
            {
                let name = format!(
                    "{}-{}.projection",
                    entry.projection_id.simple(),
                    entry.projection_generation
                );
                atomic_bytes(&staged_peers.join(&name), envelope, 0o600)?;
                staged_peer_paths.push(staged_peers.join(&name));
                final_peer_paths.push(generation.join("peer-projections").join(name));
            }
            let staged_compatibility = write_compatibility_directories(
                &staging,
                &configuration.compatibility_generations,
                compatibility_generations,
                0o600,
                0o700,
            )?;
            let final_compatibility =
                server_compatibility_paths(&generation, &configuration.compatibility_generations);
            let core_config_path = staging.join("core.toml");
            let staged_config = render_server_activation_config(
                ordinary_config,
                proxy_config,
                configuration,
                &staged_segment,
                &staged_local,
                &staged_peer_paths,
                &staged_compatibility,
                &staged_outbound,
            )?;
            atomic_bytes(&core_config_path, staged_config.as_bytes(), 0o600)?;
            let output = command_probe::output_controlled(
                ProcessCommand::new(core)
                    .args(["server", "--config"])
                    .arg(&core_config_path)
                    .arg("--check-config"),
                4 * 1024 * 1024,
                CORE_PROBE_TIMEOUT,
                control,
            )
            .context("validate unified Candy Server SD-WAN activation")?;
            if !output.status.success() {
                bail!(
                    "Candy Core rejected unified Server SD-WAN activation: {}",
                    String::from_utf8_lossy(&output.stderr)
                        .chars()
                        .take(1024)
                        .collect::<String>()
                )
            }
            let final_signing_key = generation.join("device-signing-key.raw");
            let final_grants = generation.join("grants");
            let final_transports = generation.join("transports");
            let mut final_outbound = Vec::with_capacity(discovery.outbound_candidates.len());
            for candidate in &discovery.outbound_candidates {
                let pool = parse_hex_uuid(&candidate.node_pool_id, "node pool id")?;
                let final_grant_path = final_grants.join(format!("{}.grant", pool.simple()));
                let staged_transport_path =
                    staged_transports.join(format!("{}.toml", candidate.candidate_id));
                let final_transport_path =
                    final_transports.join(format!("{}.toml", candidate.candidate_id));
                let transport = render_transport_config(
                    candidate,
                    identity,
                    &final_grant_path,
                    &final_signing_key,
                )?;
                atomic_bytes(&staged_transport_path, transport.as_bytes(), 0o600)?;
                final_outbound.push(ServerOutboundPeerActivation {
                    candidate_id: candidate.candidate_id.clone(),
                    tunnel_id: stable_tunnel_id(&candidate.candidate_id)?,
                    transport_config: final_transport_path,
                });
            }
            let final_config = render_server_activation_config(
                ordinary_config,
                proxy_config,
                configuration,
                &generation.join("segment.snapshot"),
                &generation.join("site.projection"),
                &final_peer_paths,
                &final_compatibility,
                &final_outbound,
            )?;
            atomic_bytes(&core_config_path, final_config.as_bytes(), 0o600)?;
            atomic_bytes(&staging.join("declaration.json"), &declaration_bytes, 0o600)?;
            atomic_json(
                &staging.join("grants-v1.json"),
                &grants.iter().map(|value| &value.0).collect::<Vec<_>>(),
                0o600,
            )?;
            let refresh_after = grants
                .iter()
                .map(|value| value.0.refresh_after_unix)
                .min()
                .unwrap_or(0);
            let expires_at = grants
                .iter()
                .map(|value| value.0.expires_at_unix)
                .min()
                .unwrap_or(0);
            atomic_json(
                &staging.join("activation-v1.json"),
                &ActivationDescriptor {
                    schema_version: 1,
                    activation_id: activation_id.clone(),
                    delivery_etag: etag.to_owned(),
                    delivery_sha256: delivery_digest.to_owned(),
                    projection_publication_id: configuration.projection_publication_id,
                    projection_content_hash: configuration.projection_content_hash.clone(),
                    segment_generation: configuration.segment_generation,
                    projection_generation: configuration.projection_generation,
                    core_role: "server".to_owned(),
                    core_config: "core.toml".to_owned(),
                    netd_declaration: "declaration.json".to_owned(),
                    grant_refresh_after_unix: refresh_after,
                    grant_expires_at_unix: expires_at,
                },
                0o600,
            )?;
            seal_compatibility_directories(&staging, &configuration.compatibility_generations)?;
            verify_compatibility_directories(
                &staging,
                &configuration.compatibility_generations,
                compatibility_generations,
            )?;
            File::open(&staging).and_then(|directory| directory.sync_all())?;
            fs::rename(&staging, &generation)
                .context("publish immutable Server SD-WAN activation")?;
            File::open(&activations).and_then(|directory| directory.sync_all())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = make_compatibility_directories_writable(
                &staging,
                &configuration.compatibility_generations,
            );
            let _ = fs::remove_dir_all(&staging);
        }
        result?;
    }
    checkpoint(control)?;
    publish_pointer(
        state_dir,
        "candidate",
        Path::new("activations").join(&activation_id),
    )?;
    Ok(activation_id)
}

fn publish_pointer(state_dir: &Path, name: &str, target: PathBuf) -> Result<()> {
    if !matches!(name, "candidate" | "active") {
        bail!("invalid Runtime activation pointer name")
    }
    let destination = state_dir.join(name);
    let temporary = state_dir.join(format!(".{name}.{}.tmp", Uuid::new_v4()));
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &temporary).context("stage Runtime activation pointer")?;
    #[cfg(not(unix))]
    bail!("Runtime activation pointers require a Unix platform");
    if let Err(error) = fs::rename(&temporary, &destination) {
        let _ = fs::remove_file(&temporary);
        return Err(error).context("publish Runtime activation pointer");
    }
    File::open(state_dir).and_then(|directory| directory.sync_all())?;
    Ok(())
}

fn compatibility_directory_name(segment_generation: u64) -> String {
    format!("generation-{segment_generation}")
}

fn write_compatibility_directories(
    parent: &Path,
    catalogs: &[RuntimeCompatibilityGeneration],
    decoded: &[DecodedCompatibilityGeneration],
    file_mode: u32,
    directory_mode: u32,
) -> Result<Vec<ServerCompatibilityGenerationPaths>> {
    if catalogs.len() != decoded.len() {
        bail!("compatibility catalog and decoded object counts disagree")
    }
    if catalogs.is_empty() {
        return Ok(Vec::new());
    }
    let root = parent.join("compatibility-generations");
    ensure_private_directory(&root)?;
    let mut output = Vec::with_capacity(catalogs.len());
    for (catalog, decoded_generation) in catalogs.iter().zip(decoded) {
        if catalog.segment_generation != decoded_generation.segment_generation
            || catalog.peer_projection_catalog.len() != decoded_generation.peer_projections.len()
        {
            bail!("compatibility catalog and decoded objects disagree")
        }
        let directory = root.join(compatibility_directory_name(catalog.segment_generation));
        ensure_private_directory(&directory)?;
        let segment_snapshot = directory.join("segment.snapshot");
        atomic_bytes(&segment_snapshot, &decoded_generation.segment, file_mode)?;
        let peers = directory.join("peer-projections");
        ensure_private_directory(&peers)?;
        let mut peer_projections = Vec::with_capacity(catalog.peer_projection_catalog.len());
        for (entry, envelope) in catalog
            .peer_projection_catalog
            .iter()
            .zip(&decoded_generation.peer_projections)
        {
            let path = peers.join(format!(
                "{}-{}.projection",
                entry.projection_id.simple(),
                entry.projection_generation
            ));
            atomic_bytes(&path, envelope, file_mode)?;
            peer_projections.push(path);
        }
        set_mode(&peers, directory_mode)?;
        set_mode(&directory, directory_mode)?;
        output.push(ServerCompatibilityGenerationPaths {
            segment_generation: catalog.segment_generation,
            segment_snapshot,
            peer_projections,
        });
    }
    set_mode(&root, directory_mode)?;
    Ok(output)
}

fn seal_compatibility_directories(
    parent: &Path,
    catalogs: &[RuntimeCompatibilityGeneration],
) -> Result<()> {
    if catalogs.is_empty() {
        return Ok(());
    }
    let root = parent.join("compatibility-generations");
    for catalog in catalogs {
        let directory = root.join(compatibility_directory_name(catalog.segment_generation));
        set_mode(&directory.join("segment.snapshot"), 0o400)?;
        let peers = directory.join("peer-projections");
        for entry in &catalog.peer_projection_catalog {
            set_mode(
                &peers.join(format!(
                    "{}-{}.projection",
                    entry.projection_id.simple(),
                    entry.projection_generation
                )),
                0o400,
            )?;
        }
        set_mode(&peers, 0o500)?;
        set_mode(&directory, 0o500)?;
    }
    set_mode(&root, 0o500)
}

fn make_compatibility_directories_writable(
    parent: &Path,
    catalogs: &[RuntimeCompatibilityGeneration],
) -> Result<()> {
    if catalogs.is_empty() {
        return Ok(());
    }
    let root = parent.join("compatibility-generations");
    if !root.exists() {
        return Ok(());
    }
    set_mode(&root, 0o700)?;
    for catalog in catalogs {
        let directory = root.join(compatibility_directory_name(catalog.segment_generation));
        if !directory.exists() {
            continue;
        }
        set_mode(&directory, 0o700)?;
        let peers = directory.join("peer-projections");
        if peers.exists() {
            set_mode(&peers, 0o700)?;
            for entry in &catalog.peer_projection_catalog {
                let path = peers.join(format!(
                    "{}-{}.projection",
                    entry.projection_id.simple(),
                    entry.projection_generation
                ));
                if path.exists() {
                    set_mode(&path, 0o600)?;
                }
            }
        }
        let segment = directory.join("segment.snapshot");
        if segment.exists() {
            set_mode(&segment, 0o600)?;
        }
    }
    Ok(())
}

fn verify_compatibility_directories(
    parent: &Path,
    catalogs: &[RuntimeCompatibilityGeneration],
    decoded: &[DecodedCompatibilityGeneration],
) -> Result<()> {
    if catalogs.len() != decoded.len() {
        bail!("compatibility catalog and decoded object counts disagree")
    }
    let root = parent.join("compatibility-generations");
    if catalogs.is_empty() {
        if root.exists() {
            bail!("immutable Runtime generation has an unexpected compatibility directory")
        }
        return Ok(());
    }
    require_read_only_directory(&root)?;
    for (catalog, decoded_generation) in catalogs.iter().zip(decoded) {
        let directory = root.join(compatibility_directory_name(catalog.segment_generation));
        require_read_only_directory(&directory)?;
        if read_bounded(
            &directory.join("segment.snapshot"),
            MAX_ROUTE_ENVELOPE_BYTES as u64,
        )? != decoded_generation.segment
        {
            bail!("immutable compatibility segment snapshot has conflicting content")
        }
        require_read_only_file(&directory.join("segment.snapshot"))?;
        let peers = directory.join("peer-projections");
        require_read_only_directory(&peers)?;
        for (entry, envelope) in catalog
            .peer_projection_catalog
            .iter()
            .zip(&decoded_generation.peer_projections)
        {
            if read_bounded(
                &peers.join(format!(
                    "{}-{}.projection",
                    entry.projection_id.simple(),
                    entry.projection_generation
                )),
                MAX_ROUTE_ENVELOPE_BYTES as u64,
            )? != *envelope
            {
                bail!("immutable compatibility Peer projection has conflicting content")
            }
            require_read_only_file(&peers.join(format!(
                "{}-{}.projection",
                entry.projection_id.simple(),
                entry.projection_generation
            )))?;
        }
    }
    Ok(())
}

fn require_read_only_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect read-only compatibility file: {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("compatibility catalog object must be a regular file")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o222 != 0 {
            bail!("compatibility catalog object must be read-only")
        }
    }
    Ok(())
}

fn require_read_only_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).with_context(|| {
        format!(
            "inspect read-only compatibility directory: {}",
            path.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("compatibility catalog path must be a real directory")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o222 != 0 {
            bail!("compatibility catalog directory must be read-only")
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn publish_configuration_generation(
    state_dir: &Path,
    digest: &str,
    segment: &[u8],
    projection: &[u8],
    peer_catalog: &[RuntimePeerProjection],
    peer_projections: &[Vec<u8>],
    compatibility_catalogs: &[RuntimeCompatibilityGeneration],
    decoded_compatibility: &[DecodedCompatibilityGeneration],
    route_key: &[u8],
    manifest: &[u8],
    discovery: &[u8],
    activate: bool,
) -> Result<()> {
    validate_hex(digest, 32, "Runtime configuration digest")?;
    let generations = state_dir.join("generations");
    ensure_private_directory(&generations)?;
    let generation = generations.join(digest);
    if !generation.exists() {
        let staging = generations.join(format!(".{digest}.{}.tmp", Uuid::new_v4()));
        ensure_private_directory(&staging)?;
        let write_result = (|| {
            atomic_bytes(&staging.join("segment.snapshot"), segment, 0o600)?;
            atomic_bytes(&staging.join("site.projection"), projection, 0o600)?;
            let peers = staging.join("peer-projections");
            ensure_private_directory(&peers)?;
            for (entry, envelope) in peer_catalog.iter().zip(peer_projections) {
                atomic_bytes(
                    &peers.join(format!(
                        "{}-{}.projection",
                        entry.projection_id.simple(),
                        entry.projection_generation
                    )),
                    envelope,
                    0o600,
                )?;
            }
            write_compatibility_directories(
                &staging,
                compatibility_catalogs,
                decoded_compatibility,
                0o600,
                0o700,
            )?;
            atomic_bytes(&staging.join("route-signing-public-key"), route_key, 0o600)?;
            atomic_bytes(&staging.join("configuration-v1.json"), manifest, 0o600)?;
            atomic_bytes(&staging.join("discovery-v1.json"), discovery, 0o600)?;
            seal_compatibility_directories(&staging, compatibility_catalogs)?;
            verify_compatibility_directories(
                &staging,
                compatibility_catalogs,
                decoded_compatibility,
            )?;
            File::open(&staging)
                .and_then(|directory| directory.sync_all())
                .context("sync staged Runtime configuration")?;
            fs::rename(&staging, &generation)
                .context("publish Runtime configuration generation")?;
            File::open(&generations)
                .and_then(|directory| directory.sync_all())
                .context("sync Runtime generation directory")
        })();
        if write_result.is_err() {
            let _ = make_compatibility_directories_writable(&staging, compatibility_catalogs);
            let _ = fs::remove_dir_all(&staging);
        }
        write_result?;
    } else {
        let metadata = fs::symlink_metadata(&generation)
            .context("inspect existing Runtime configuration generation")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("Runtime configuration generation is not a real directory")
        }
        if read_bounded(
            &generation.join("segment.snapshot"),
            MAX_ROUTE_ENVELOPE_BYTES as u64,
        )? != segment
            || read_bounded(
                &generation.join("site.projection"),
                MAX_ROUTE_ENVELOPE_BYTES as u64,
            )? != projection
            || read_bounded(&generation.join("route-signing-public-key"), 128)? != route_key
            || read_bounded(
                &generation.join("configuration-v1.json"),
                MAX_CONFIGURATION_BYTES,
            )? != manifest
            || read_bounded(&generation.join("discovery-v1.json"), 1024 * 1024)? != discovery
        {
            bail!("immutable Runtime configuration generation has conflicting content")
        }
        for (entry, envelope) in peer_catalog.iter().zip(peer_projections) {
            if read_bounded(
                &generation.join("peer-projections").join(format!(
                    "{}-{}.projection",
                    entry.projection_id.simple(),
                    entry.projection_generation
                )),
                MAX_ROUTE_ENVELOPE_BYTES as u64,
            )? != *envelope
            {
                bail!("immutable Peer projection has conflicting content")
            }
        }
        verify_compatibility_directories(
            &generation,
            compatibility_catalogs,
            decoded_compatibility,
        )?;
    }

    if !activate {
        return Ok(());
    }

    let current = state_dir.join("configuration");
    if current.exists() && !fs::symlink_metadata(&current)?.file_type().is_symlink() {
        let legacy = generations.join(format!("legacy-{}", Uuid::new_v4()));
        fs::rename(&current, legacy).context("preserve legacy Runtime configuration")?;
    }
    let next = state_dir.join(format!(".configuration.{}.tmp", Uuid::new_v4()));
    #[cfg(unix)]
    std::os::unix::fs::symlink(Path::new("generations").join(digest), &next)
        .context("stage Runtime configuration pointer")?;
    #[cfg(not(unix))]
    bail!("atomic Runtime generation pointers require a Unix platform");
    if let Err(error) = fs::rename(&next, &current) {
        let _ = fs::remove_file(&next);
        return Err(error).context("activate Runtime configuration generation");
    }
    File::open(state_dir)
        .and_then(|directory| directory.sync_all())
        .context("sync active Runtime configuration pointer")?;
    Ok(())
}

fn ensure_private_directory(path: &Path) -> Result<()> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path).context("inspect Runtime state directory")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("Runtime state directory must be a real directory")
        }
    } else {
        let parent = path
            .parent()
            .context("Runtime state directory has no parent")?;
        if !parent.exists() {
            fs::create_dir_all(parent).context("create Runtime state parent directory")?;
        }
        let parent_metadata =
            fs::symlink_metadata(parent).context("inspect Runtime state parent directory")?;
        if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
            bail!("Runtime state parent must be a real directory")
        }
        fs::create_dir(path).context("create Runtime state directory")?;
        set_owner(path, &parent_metadata)?;
        set_mode(path, 0o700)?;
    }
    set_mode(path, 0o700)?;
    Ok(())
}

fn ensure_private_state_root(path: &Path) -> Result<()> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path).context("inspect Runtime state root")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("Runtime state root must be a real directory")
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o777 != 0o700 {
                bail!("Runtime state root must have mode 0700")
            }
        }
    }
    ensure_private_directory(path)
}

fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > maximum
    {
        bail!("{} is not a bounded regular file", path.display())
    }
    fs::read(path).with_context(|| format!("read {}", path.display()))
}

fn read_bounded_json<T: DeserializeOwned>(path: &Path, maximum: u64) -> Result<T> {
    serde_json::from_slice(&read_bounded(path, maximum)?)
        .with_context(|| format!("parse {}", path.display()))
}

fn atomic_json(path: &Path, value: &impl Serialize, mode: u32) -> Result<()> {
    atomic_bytes(path, &serde_json::to_vec(value)?, mode)
}

fn atomic_public_json(path: &Path, value: &impl Serialize, mode: u32) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    let parent = path.parent().context("public state path has no parent")?;
    let metadata = fs::symlink_metadata(parent).context("inspect public state directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("public state directory must be a real directory")
    }
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap().to_string_lossy(),
        Uuid::new_v4()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options
        .open(&temporary)
        .context("create atomic public state file")?;
    file.write_all(&bytes)
        .context("write atomic public state file")?;
    file.sync_all().context("sync atomic public state file")?;
    set_file_mode(&file, mode)?;
    drop(file);
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error).context("replace atomic public state file");
    }
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("sync public state directory")?;
    Ok(())
}

fn atomic_bytes(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().context("state path has no parent")?;
    ensure_private_directory(parent)?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap().to_string_lossy(),
        Uuid::new_v4()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options
        .open(&temporary)
        .context("create atomic state file")?;
    let parent_metadata = fs::symlink_metadata(parent).context("inspect state file parent")?;
    set_file_owner(&file, &parent_metadata)?;
    file.write_all(bytes).context("write atomic state file")?;
    file.sync_all().context("sync atomic state file")?;
    set_file_mode(&file, mode)?;
    drop(file);
    fs::rename(&temporary, path).context("replace atomic state file")?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("sync Runtime state directory")?;
    Ok(())
}

#[cfg(unix)]
fn set_file_owner(file: &File, owner: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let result = unsafe {
        nix::libc::fchown(
            file.as_raw_fd(),
            owner.uid() as nix::libc::uid_t,
            owner.gid() as nix::libc::gid_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("set state file owner");
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_file_owner(_file: &File, _owner: &fs::Metadata) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_owner(path: &Path, owner: &fs::Metadata) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let result = unsafe {
        nix::libc::chown(
            path.as_ptr(),
            owner.uid() as nix::libc::uid_t,
            owner.gid() as nix::libc::gid_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("set state directory owner");
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_owner(_path: &Path, _owner: &fs::Metadata) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_file_mode(file: &File, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_file_mode(_file: &File, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    mod cloud_fault_tests;
    #[test]
    fn policy_resync_clears_conditional_fetch_without_forgetting_active_proof() {
        let publication = Uuid::new_v4();
        let mut state = SyncState {
            etag: Some("old-etag".into()),
            activation_rejected_etag: Some("rejected-etag".into()),
            activation_rejected_at_unix: Some(42),
            projection_publication_id: Some(publication),
            projection_content_hash: Some("signed-hash".into()),
            activation_phase: Some("commit".into()),
            activation_required: true,
            ..SyncState::default()
        };
        state.request_policy_resync();
        assert!(state.etag.is_none());
        assert!(state.activation_rejected_etag.is_none());
        assert!(state.activation_rejected_at_unix.is_none());
        assert_eq!(state.projection_publication_id, Some(publication));
        assert_eq!(
            state.projection_content_hash.as_deref(),
            Some("signed-hash")
        );
        assert_eq!(state.activation_phase.as_deref(), Some("commit"));
        assert!(state.activation_required);
    }

    #[test]
    fn chunked_response_is_bounded_before_collecting_the_entire_body() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0_u8; 4096];
            assert!(socket.read(&mut request).unwrap() > 0);
            socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1000\r\n").unwrap();
            let _ = socket.write_all(&[b'x'; 4096]);
            let _ = socket.write_all(b"\r\n0\r\n\r\n");
        });
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let response = client.get(format!("http://{address}/")).send().unwrap();
        assert_eq!(response.content_length(), None);
        let error = bounded_response(response, 1024).unwrap_err();
        assert!(error.to_string().contains("response size is invalid"));
        server.join().unwrap();
    }

    use super::*;

    #[test]
    fn route_diagnostics_require_matching_generation_and_truthful_probe_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("route-diagnostics-v1.json");
        let now = unix_now().unwrap();
        let document = serde_json::json!({
            "schema_version": 1,
            "generation": 7,
            "integrity": "consistent",
            "expected_snapshot_sha256": "11".repeat(32),
            "observed_snapshot_sha256": "11".repeat(32),
            "expected_routes": 3,
            "observed_routes": 3,
            "orphaned_routes": 0,
            "reconcile_attempts": 2,
            "reconcile_successes": 2,
            "last_checked_at_unix": now,
            "last_reconciled_at_unix": now,
            "last_recovered_at_unix": now,
            "last_recovery_duration_ms": 12,
            "last_error_code": null,
            "probe_state": "unreported",
            "probe_targets": 0,
            "probe_successes": 0,
            "probe_rtt_ms": null,
            "probe_checked_at_unix": null
        });
        fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();

        let diagnostics = read_route_diagnostics(directory.path(), 7)
            .unwrap()
            .expect("matching diagnostics");
        assert_eq!(diagnostics.integrity, "consistent");
        assert_eq!(diagnostics.probe_state, "unreported");
        assert!(read_route_diagnostics(directory.path(), 8).is_err());

        let mut forged = document;
        forged["probe_state"] = serde_json::json!("succeeded");
        fs::write(&path, serde_json::to_vec(&forged).unwrap()).unwrap();
        assert!(read_route_diagnostics(directory.path(), 7).is_err());
    }

    #[test]
    fn route_diagnostics_validate_bounded_issue_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("route-diagnostics-v1.json");
        let now = unix_now().unwrap();
        let document = serde_json::json!({
            "schema_version": 2,
            "generation": 7,
            "integrity": "drifted",
            "expected_snapshot_sha256": "11".repeat(32),
            "observed_snapshot_sha256": "22".repeat(32),
            "expected_routes": 1,
            "observed_routes": 1,
            "orphaned_routes": 1,
            "reconcile_attempts": 2,
            "reconcile_successes": 1,
            "last_checked_at_unix": now,
            "last_reconciled_at_unix": now,
            "last_recovered_at_unix": null,
            "last_recovery_duration_ms": 12,
            "last_error_code": "route_snapshot_mismatch",
            "probe_state": "pending",
            "probe_targets": 1,
            "probe_successes": 0,
            "probe_rtt_ms": null,
            "probe_checked_at_unix": null,
            "active_issues": [{
                "prefix": "10.0.0.0/24",
                "table_id": 20001,
                "expected_kind": "link",
                "observed_kind": "throw",
                "reason": "stale_failed_prefix_throw",
                "action": "restore_signed_route"
            }],
            "last_recovered_issues": []
        });
        fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
        let diagnostics = read_route_diagnostics(directory.path(), 7)
            .unwrap()
            .expect("versioned route diagnostics");
        assert_eq!(diagnostics.active_issues.len(), 1);

        let mut invalid = document;
        invalid["active_issues"][0]["prefix"] = serde_json::json!("10.0.0.1/24");
        fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(read_route_diagnostics(directory.path(), 7).is_err());
    }

    #[test]
    fn certificate_renewal_window_and_backoff_are_bounded() {
        let now = DateTime::parse_from_rfc3339("2026-09-03T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(!certificate_renewal_due("2026-09-06T00:00:01Z", now).unwrap());
        assert!(certificate_renewal_due("2026-09-06T00:00:00Z", now).unwrap());
        assert!(certificate_renewal_due("2026-09-02T00:00:00Z", now).unwrap());
        assert!(certificate_renewal_due("invalid", now).is_err());
        assert_eq!(certificate_renewal_backoff(1), 30);
        assert_eq!(certificate_renewal_backoff(2), 60);
        assert_eq!(
            certificate_renewal_backoff(u32::MAX),
            CERTIFICATE_RENEWAL_MAX_BACKOFF_SECONDS
        );
    }

    #[test]
    fn certificate_renewal_wire_contract_contains_no_device_scope() {
        let request_id = Uuid::parse_str("018f8f72-43b8-7f1d-8d5d-4bb13253acaa").unwrap();
        let request = serde_json::to_value(CertificateRenewalRequest {
            request_id: request_id.to_string(),
        })
        .unwrap();
        assert_eq!(
            request,
            serde_json::json!({"request_id": request_id.to_string()})
        );
        assert!(serde_json::from_value::<CertificateRenewalResponse>(serde_json::json!({
            "certificate_der": "AA==",
            "certificate_chain_pem": "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
            "not_after": "2026-09-10T00:00:00Z",
            "replayed": true
        }))
        .is_ok());
    }

    #[test]
    fn completed_certificate_renewal_state_is_removed_idempotently() {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("certificate-renewal-v1.json");
        fs::write(&state_path, b"stale").unwrap();

        remove_certificate_renewal_state(&state_path, directory.path()).unwrap();
        assert!(!state_path.exists());
        remove_certificate_renewal_state(&state_path, directory.path()).unwrap();
    }

    #[test]
    fn local_network_routes_are_canonical_sorted_and_deduplicated() {
        let routes = r#"
10.20.30.77/24 dev eth1 proto kernel scope link src 10.20.30.9 metric 10
192.168.50.0/24 dev br-lan proto kernel scope link src 192.168.50.1
10.20.30.0/24 dev eth1 proto kernel scope link src 10.20.30.8
"#;
        let networks = parse_local_networks(routes);

        assert_eq!(networks.len(), 2);
        assert!(networks.windows(2).all(|pair| {
            (&pair[0].interface_name, &pair[0].cidr, &pair[0].address)
                < (&pair[1].interface_name, &pair[1].cidr, &pair[1].address)
        }));
        let eth1 = networks
            .iter()
            .find(|network| network.interface_name == "eth1")
            .unwrap();
        assert_eq!(eth1.cidr, "10.20.30.0/24");
        assert_eq!(eth1.address, "10.20.30.8");
        assert_eq!(eth1.kind, "direct_ipv4");
        assert_eq!(eth1.network_id.len(), 64);
        assert!(eth1.network_id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    #[test]
    fn netd_declaration_sorts_prefixes_numerically_not_lexically() {
        let mut report = discovery();
        report.netd.underlay_ipv4_exclusions = vec!["104.243.28.153/32".into()];
        let cloud_endpoints = ["47.83.1.189:443".parse().unwrap()];
        let declaration = build_netd_declaration(&report, &cloud_endpoints).unwrap();
        assert_eq!(
            declaration
                .exclusions
                .iter()
                .map(|item| (item.prefix.as_str(), item.kind))
                .collect::<Vec<_>>(),
            vec![
                ("47.83.1.189/32", "cloud-api"),
                ("104.243.28.153/32", "hub-endpoint"),
            ]
        );
    }

    #[test]
    fn local_network_routes_exclude_unsafe_or_virtual_entries() {
        let routes = r#"
default via 192.0.2.1 dev eth0 proto static
127.0.0.0/8 dev lo proto kernel scope link src 127.0.0.1
169.254.0.0/16 dev eth0 proto kernel scope link src 169.254.4.5
0.0.0.0/8 dev eth0 proto kernel scope link src 0.0.0.1
192.168.1.0/24 dev candy0 proto kernel scope link src 192.168.1.1
192.168.2.0/24 dev tun0 proto kernel scope link src 192.168.2.1
192.168.3.0/24 dev utun4 proto kernel scope link src 192.168.3.1
192.168.4.0/24 dev interface-name-too-long proto kernel scope link src 192.168.4.1
192.168.5.0/24 dev eth0 proto kernel scope link
192.168.6.0/33 dev eth0 proto kernel scope link src 192.168.6.1
192.168.7.0/24 dev eth0 proto kernel scope link src invalid
192.168.8.0/24 dev eth0 proto kernel scope link src 192.168.9.1
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1
172.18.0.0/16 dev br-a1b2c3d4e5f6 proto kernel scope link src 172.18.0.1
10.42.0.0/16 dev cni0 proto kernel scope link src 10.42.0.1
10.0.0.0/8 dev br-home proto kernel scope link src 10.0.0.1
"#;

        assert_eq!(
            parse_local_networks(routes),
            vec![LocalNetworkTelemetry {
                network_id: local_network_id("br-home", "10.0.0.0/8"),
                interface_name: "br-home".into(),
                cidr: "10.0.0.0/8".into(),
                address: "10.0.0.1".into(),
                kind: "direct_ipv4",
            }]
        );
    }

    #[test]
    fn container_bridge_detection_does_not_hide_operator_bridges() {
        assert!(virtual_interface("docker0"));
        assert!(virtual_interface("br-a1b2c3d4e5f6"));
        assert!(virtual_interface("podman1"));
        assert!(virtual_interface("cni-podman0"));
        assert!(!virtual_interface("br-lan"));
        assert!(!virtual_interface("br-office"));
        assert!(!virtual_interface("eth0"));
    }

    #[test]
    fn local_network_id_is_stable_and_bound_to_interface_and_canonical_cidr() {
        let first = parse_local_network_route(
            "192.168.7.19/24 dev br-lan proto kernel scope link src 192.168.7.1",
        )
        .unwrap();
        let same = parse_local_network_route(
            "192.168.7.0/24 dev br-lan proto kernel scope link src 192.168.7.2",
        )
        .unwrap();
        let other_interface = parse_local_network_route(
            "192.168.7.0/24 dev eth0 proto kernel scope link src 192.168.7.1",
        )
        .unwrap();
        let other_network = parse_local_network_route(
            "192.168.8.0/24 dev br-lan proto kernel scope link src 192.168.8.1",
        )
        .unwrap();

        assert_eq!(first.cidr, "192.168.7.0/24");
        assert_eq!(
            first.network_id,
            "0c733427cadad740e05695151d376806bf3a6700ddbfd77cee83c5613eaeca8f"
        );
        assert_eq!(first.network_id, same.network_id);
        assert_ne!(first.network_id, other_interface.network_id);
        assert_ne!(first.network_id, other_network.network_id);
    }

    #[test]
    fn local_network_reporting_has_a_deterministic_bound() {
        let routes = (0..80)
            .map(|index| {
                format!("10.{index}.0.0/16 dev eth0 proto kernel scope link src 10.{index}.0.1")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let networks = parse_local_networks(&routes);

        assert_eq!(networks.len(), MAX_LOCAL_NETWORKS);
        assert!(networks.windows(2).all(|pair| pair[0].cidr < pair[1].cidr));
    }

    fn core_status_v2() -> CoreRuntimeStatus {
        CoreRuntimeStatus {
            schema_version: 2,
            generation: 7,
            policy_generation: 7,
            pid: std::process::id(),
            lifecycle: "active".into(),
            dataplane_phase: Some("data_plane_active".into()),
            configured_peers: 1,
            active_peers: 1,
            required_route_owners: 1,
            ready_route_owners: 1,
            failed_prefixes: Vec::new(),
            fail_open_required: false,
            steering_suspended: false,
            last_error_code: None,
            last_error_detail: None,
            counters: CorePacketCounters {
                tun_bytes_received: 3_000,
                tun_bytes_sent: 5_000,
            },
            paths: vec![CorePathStatus {
                peer_attachment_id: "11".repeat(16),
                candidate_id: Some("22".repeat(16)),
                path_kind: "direct".into(),
                transport: "quic_udp".into(),
                connection_epoch: 1,
                rtt_micros: 12_500,
                rtt_variance_micros: 1_500,
                rtt_sample_count: 3,
                tx_bytes: 9_000,
                rx_bytes: 8_000,
                sent_packets: 140,
                lost_packets: 4,
                congestion_window_bytes: 64_000,
                path_mtu: 1_400,
                reconnects: 2,
                path_changes: 1,
                transport_mode: Some("stream_primary".into()),
                route_generation: Some(7),
                congestion_state: Some("normal".into()),
                stream_count: Some(2),
                ready_streams: Some(2),
                probe_misses: Some(0),
                queue_depth: Some(4),
                queue_limit: Some(1024),
                last_ack_seq: Some(140),
                streams: vec![CoreStreamStatus {
                    slot: 0,
                    stream_id: 101,
                    state: "ready".into(),
                    generation: 7,
                    tx_packets: 70,
                    rx_packets: 68,
                    tx_bytes: 4_500,
                    rx_bytes: 4_000,
                    tx_frames: 70,
                    rx_frames: 68,
                    active_flows: 2,
                    queue_depth: 4,
                    queue_limit: 1024,
                    queue_peak: 18,
                    last_ack_seq: Some(70),
                    ack_rtt_micros: Some(2_000),
                    reset_count: 0,
                    decode_errors: 0,
                    high_watermark_hits: 0,
                    low_watermark_hits: 1,
                    blocked_micros: 0,
                    send_window_bytes: 64_000,
                    last_tx_monotonic_ms: Some(10_000),
                    last_rx_monotonic_ms: Some(10_001),
                    last_error_code: None,
                }],
            }],
            reconnects: 2,
            path_changes: 1,
            transport_mode: Some("stream_primary".into()),
        }
    }

    #[test]
    fn runtime_performance_uses_same_generation_monotonic_deltas() {
        let boot_id = Uuid::new_v4();
        let status = core_status_v2();
        let mut previous = runtime_telemetry_sample(boot_id, 1, 1_000, &status);
        previous.tun_bytes_received = 1_000;
        previous.tun_bytes_sent = 2_000;
        previous
            .paths
            .get_mut(&"11".repeat(16))
            .unwrap()
            .sent_packets = 100;
        previous
            .paths
            .get_mut(&"11".repeat(16))
            .unwrap()
            .lost_packets = 2;
        let current = runtime_telemetry_sample(boot_id, 2, 3_000, &status);

        assert_eq!(
            derive_runtime_performance(Some(&status), Some(&previous), Some(&current)),
            DerivedRuntimePerformance {
                rtt_ms: Some(13),
                jitter_ms: Some(2),
                packet_loss_ppm: Some(50_000),
                rx_bps: Some(12_000),
                tx_bps: Some(8_000),
                reconnects: Some(2),
                path_changes: Some(1),
            }
        );
    }

    #[test]
    fn stream_telemetry_is_projected_with_real_counters_and_generation() {
        let status = core_status_v2();
        let boot_id = Uuid::new_v4();
        let previous = runtime_telemetry_sample(boot_id, 1, 1_000, &status);
        let mut next_status = core_status_v2();
        next_status.paths[0].streams[0].tx_bytes = 8_500;
        next_status.paths[0].streams[0].rx_bytes = 8_000;
        let current = runtime_telemetry_sample(boot_id, 2, 3_000, &next_status);
        let paths =
            derive_runtime_paths(Some(&next_status), Some(&previous), Some(&current)).unwrap();
        assert_eq!(paths[0].transport_mode.as_deref(), Some("stream_primary"));
        assert_eq!(paths[0].route_generation, Some(7));
        assert_eq!(paths[0].queue_depth, Some(4));
        assert_eq!(paths[0].last_ack_seq, Some(140));
        assert_eq!(paths[0].streams.len(), 1);
        assert_eq!(paths[0].streams[0].slot, 0);
        assert_eq!(paths[0].streams[0].tx_bps, Some(16_000));
        assert_eq!(paths[0].streams[0].rx_bps, Some(16_000));
        assert_eq!(paths[0].streams[0].queue_peak, 18);
    }

    #[test]
    fn runtime_performance_never_diffs_across_connection_epoch_or_old_core() {
        let boot_id = Uuid::new_v4();
        let status = core_status_v2();
        let mut previous = runtime_telemetry_sample(boot_id, 1, 1_000, &status);
        previous
            .paths
            .get_mut(&"11".repeat(16))
            .unwrap()
            .connection_epoch = 9;
        let current = runtime_telemetry_sample(boot_id, 2, 3_000, &status);
        assert_eq!(
            derive_runtime_performance(Some(&status), Some(&previous), Some(&current))
                .packet_loss_ppm,
            None
        );

        let mut old = core_status_v2();
        old.schema_version = 1;
        assert_eq!(
            derive_runtime_performance(Some(&old), None, None),
            DerivedRuntimePerformance::default()
        );
    }

    #[test]
    fn runtime_path_telemetry_uses_canonical_ids_and_real_transport_counters() {
        let boot_id = Uuid::new_v4();
        let status = core_status_v2();
        let mut previous = runtime_telemetry_sample(boot_id, 1, 1_000, &status);
        let path = previous.paths.get_mut(&"11".repeat(16)).unwrap();
        path.tx_bytes = 1_000;
        path.rx_bytes = 2_000;
        path.sent_packets = 100;
        path.lost_packets = 2;
        let current = runtime_telemetry_sample(boot_id, 2, 3_000, &status);
        let paths = derive_runtime_paths(Some(&status), Some(&previous), Some(&current)).unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(
            paths[0].peer_attachment_id,
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(
            paths[0].candidate_id.as_deref(),
            Some("22222222-2222-2222-2222-222222222222")
        );
        assert_eq!(paths[0].tx_bps, Some(32_000));
        assert_eq!(paths[0].rx_bps, Some(24_000));
        assert_eq!(paths[0].packet_loss_ppm, Some(50_000));
    }

    fn args(state_dir: PathBuf, server_mode: bool, public_endpoints: Vec<SocketAddr>) -> Args {
        Args {
            invocation_control: None,
            state_dir,
            run_dir: PathBuf::from("/run/candy"),
            identity_dir: None,
            ca_certificate: None,
            core: None,
            server_config: server_mode.then(|| PathBuf::from("/etc/candy/server.toml")),
            proxy_config: None,
            public_endpoints,
            command: Command::SyncOnce,
        }
    }

    #[test]
    #[cfg(unix)]
    fn active_core_status_is_bound_to_activation_generation_and_live_process() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let run = root.path().join("run");
        let activation_id = "11".repeat(32);
        let activation = state.join("activations").join(&activation_id);
        fs::create_dir_all(&activation).unwrap();
        fs::create_dir_all(&run).unwrap();
        fs::write(
            activation.join("activation-v1.json"),
            serde_json::json!({
                "schema_version": 1,
                "activation_id": activation_id,
                "delivery_etag": format!("\"sha256-{}\"", "22".repeat(32)),
                "delivery_sha256": "22".repeat(32),
                "projection_publication_id": Uuid::new_v4(),
                "projection_content_hash": "33".repeat(32),
                "segment_generation": 4,
                "projection_generation": 7,
                "core_role": "client_sdwan",
                "core_config": "core.toml",
                "netd_declaration": "netd.json",
                "grant_refresh_after_unix": 0,
                "grant_expires_at_unix": 0
            })
            .to_string(),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            Path::new("activations").join(&activation_id),
            state.join("active"),
        )
        .unwrap();
        assert_eq!(
            verified_local_runtime_state(&state, &run).unwrap(),
            "fail-open"
        );
        assert_eq!(
            verified_local_runtime_snapshot(&state, &run)
                .unwrap()
                .3
                .as_deref(),
            Some("runtime_activation_unavailable")
        );
        let proof_path = state.join("active-activation-v1.json");
        fs::write(
            &proof_path,
            serde_json::json!({
                "schema_version": 1,
                "activation_id": activation_id,
                "candidate_target": format!("activations/{activation_id}"),
                "projection_generation": 7,
                "delivery_etag": format!("\"sha256-{}\"", "22".repeat(32)),
                "agent_pid": std::process::id(),
                "state": "committed",
                "committed_at_unix": 1
            })
            .to_string(),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&proof_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(
            run.join("sdwan-status.json"),
            serde_json::json!({
                "schema_version": 1,
                "registration": {"state": "registered"},
                "runtime": {"state": "reconnecting"}
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            state.join("status-v1.json"),
            serde_json::json!({
                "schema_version": 1,
                "registration": {"state": "registered", "cloud_address": "https://cloud.example.test", "last_error": ""},
                "runtime": {"state": "reconnecting", "updated_at": 1, "last_error": ""},
                "site": null,
                "segment": null,
                "tun": {"state": "unavailable", "full_duplex": null},
                "peers": [],
                "path": null,
                "egress": {"local": null, "remote": null},
                "dns": {"state": "unavailable"}
            })
            .to_string(),
        )
        .unwrap();
        let activation_status = run.join(format!("sdwan-{activation_id}.status.json"));
        fs::write(
            &activation_status,
            serde_json::json!({
                "schema_version": 3,
                "generation": 6,
                "policy_generation": 7,
                "pid": std::process::id(),
                "lifecycle": "active",
                "configured_peers": 1,
                "active_peers": 1,
                "required_route_owners": 1,
                "ready_route_owners": 1,
                "fail_open_required": false,
                "last_error_code": null
            })
            .to_string(),
        )
        .unwrap();
        let status = read_active_core_status(&state, &run, false)
            .unwrap()
            .unwrap();
        assert_eq!(status.lifecycle, "active");
        assert_eq!(status.generation, 6);
        assert_eq!(status.policy_generation, 7);
        assert_eq!(status.active_peers, 1);
        assert_eq!(status.schema_version, 3);
        assert_eq!(
            verified_local_runtime_state(&state, &run).unwrap(),
            "running"
        );
        assert_eq!(
            project_verified_local_runtime_status(&state, &run).unwrap(),
            "running"
        );
        for path in [state.join("status-v1.json"), run.join("sdwan-status.json")] {
            let product: serde_json::Value =
                serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            assert_eq!(product["runtime"]["state"], "running");
        }
        assert_eq!(
            fs::symlink_metadata(state.join("status-v1.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(run.join("sdwan-status.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        fs::write(
            &activation_status,
            serde_json::json!({
                "schema_version": 3,
                "generation": 6,
                "policy_generation": 7,
                "pid": std::process::id(),
                "lifecycle": "active",
                "configured_peers": 1,
                "active_peers": 0,
                "required_route_owners": 1,
                "ready_route_owners": 0,
                "fail_open_required": false,
                "last_error_code": null
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            verified_local_runtime_state(&state, &run).unwrap(),
            "fail-open"
        );
        assert_eq!(
            verified_local_runtime_snapshot(&state, &run)
                .unwrap()
                .3
                .as_deref(),
            Some("core_route_readiness_lost")
        );
        project_verified_local_runtime_status(&state, &run).unwrap();
        let product: serde_json::Value =
            serde_json::from_slice(&fs::read(state.join("status-v1.json")).unwrap()).unwrap();
        assert_eq!(
            product["runtime"]["last_error_code"],
            "core_route_readiness_lost"
        );

        fs::write(
            &activation_status,
            serde_json::json!({
                "schema_version": 1,
                "generation": 8,
                "pid": std::process::id(),
                "lifecycle": "active",
                "configured_peers": 1,
                "active_peers": 1,
                "required_route_owners": 1,
                "ready_route_owners": 1,
                "fail_open_required": false,
                "last_error_code": null
            })
            .to_string(),
        )
        .unwrap();
        assert!(read_active_core_status(&state, &run, false)
            .unwrap()
            .is_none());
        assert_eq!(
            verified_local_runtime_state(&state, &run).unwrap(),
            "fail-open"
        );
        assert_eq!(
            verified_local_runtime_snapshot(&state, &run)
                .unwrap()
                .3
                .as_deref(),
            Some("core_status_invalid")
        );

        fs::write(
            &activation_status,
            serde_json::json!({
                "schema_version": 1,
                "generation": 7,
                "pid": u32::MAX,
                "lifecycle": "active",
                "configured_peers": 1,
                "active_peers": 1,
                "required_route_owners": 1,
                "ready_route_owners": 1,
                "fail_open_required": false,
                "last_error_code": null
            })
            .to_string(),
        )
        .unwrap();
        assert!(read_active_core_status(&state, &run, false)
            .unwrap()
            .is_none());
        assert_eq!(
            verified_local_runtime_snapshot(&state, &run)
                .unwrap()
                .3
                .as_deref(),
            Some("core_exit")
        );
        assert_eq!(
            verified_local_runtime_state(&state, &run).unwrap(),
            "fail-open"
        );
        let failure_marker = activation_status.with_file_name(format!(
            "{}.error.json",
            activation_status.file_name().unwrap().to_string_lossy()
        ));
        fs::write(
            &failure_marker,
            serde_json::json!({
                "schema_version": 1,
                "generation": 7,
                "error_code": "netd_lease_failed"
            })
            .to_string(),
        )
        .unwrap();
        fs::set_permissions(&failure_marker, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            verified_local_runtime_snapshot(&state, &run)
                .unwrap()
                .3
                .as_deref(),
            Some("netd_lease_failed")
        );
        fs::remove_file(failure_marker).unwrap();

        fs::remove_file(&activation_status).unwrap();
        assert!(read_active_core_status(&state, &run, false)
            .unwrap()
            .is_none());
        assert_eq!(
            verified_local_runtime_snapshot(&state, &run)
                .unwrap()
                .3
                .as_deref(),
            Some("core_status_unavailable")
        );

        fs::write(
            run.join("sdwan-status.json"),
            serde_json::json!({
                "schema_version": 1,
                "generation": 7,
                "pid": std::process::id(),
                "lifecycle": "active",
                "configured_peers": 1,
                "active_peers": 1,
                "required_route_owners": 1,
                "ready_route_owners": 1,
                "fail_open_required": false,
                "last_error_code": null
            })
            .to_string(),
        )
        .unwrap();
        assert!(read_active_core_status(&state, &run, false)
            .unwrap()
            .is_none());
        let legacy = read_active_core_status(&state, &run, true)
            .unwrap()
            .unwrap();
        assert_eq!(legacy.generation, 7);
    }

    struct ActiveContractFixture {
        _root: tempfile::TempDir,
        state: PathBuf,
        run: PathBuf,
        activation_id: String,
        activation: PathBuf,
        status: PathBuf,
    }

    impl ActiveContractFixture {
        fn proof_path(&self) -> PathBuf {
            self.state.join("active-activation-v1.json")
        }

        fn write_proof(&self, value: serde_json::Value) {
            atomic_json(&self.proof_path(), &value, 0o600).unwrap();
        }

        fn write_status(&self, value: serde_json::Value) {
            fs::write(&self.status, value.to_string()).unwrap();
        }

        fn assert_not_running(&self) {
            assert_ne!(
                verified_local_runtime_state(&self.state, &self.run).ok(),
                Some("running")
            );
        }
    }

    fn active_contract_fixture() -> ActiveContractFixture {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let run = root.path().join("run");
        let activation_id = "a".repeat(64);
        let activation = state.join("activations").join(&activation_id);
        fs::create_dir_all(&activation).unwrap();
        fs::create_dir_all(&run).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(state.join("activations"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&activation, fs::Permissions::from_mode(0o700)).unwrap();
        atomic_json(
            &activation.join("activation-v1.json"),
            &serde_json::json!({
                "schema_version": 1,
                "activation_id": activation_id,
                "delivery_etag": format!("\"sha256-{}\"", "b".repeat(64)),
                "delivery_sha256": "b".repeat(64),
                "projection_publication_id": Uuid::from_bytes([1; 16]),
                "projection_content_hash": "c".repeat(64),
                "segment_generation": 4,
                "projection_generation": 7,
                "core_role": "client_sdwan",
                "core_config": "core.toml",
                "netd_declaration": "netd.json",
                "grant_refresh_after_unix": 0,
                "grant_expires_at_unix": 0
            }),
            0o600,
        )
        .unwrap();
        let target = Path::new("activations").join(&activation_id);
        symlink(&target, state.join("active")).unwrap();
        let fixture = ActiveContractFixture {
            _root: root,
            state,
            run,
            activation_id,
            status: PathBuf::new(),
            activation,
        };
        let status = fixture
            .run
            .join(format!("sdwan-{}.status.json", fixture.activation_id));
        let fixture = ActiveContractFixture { status, ..fixture };
        fixture.write_proof(serde_json::json!({
            "schema_version": 1,
            "activation_id": fixture.activation_id,
            "candidate_target": target,
            "projection_generation": 7,
            "delivery_etag": format!("\"sha256-{}\"", "b".repeat(64)),
            "agent_pid": std::process::id(),
            "state": "committed",
            "committed_at_unix": 1_787_350_000_u64
        }));
        fixture.write_status(serde_json::json!({
            "schema_version": 3,
            "generation": 7,
            "pid": std::process::id(),
            "lifecycle": "active",
            "configured_peers": 2,
            "active_peers": 2,
            "required_route_owners": 2,
            "ready_route_owners": 2,
            "fail_open_required": false,
            "last_error_code": null
        }));
        fixture
    }

    #[test]
    #[cfg(unix)]
    fn running_requires_committed_unsuspended_route_readiness() {
        let fixture = active_contract_fixture();
        assert_eq!(
            verified_local_runtime_state(&fixture.state, &fixture.run).unwrap(),
            "running"
        );

        // The Agent is restarted independently from Core. Its PID in the
        // durable activation proof may therefore be stale while the current
        // activation and Core status remain valid.
        fixture.write_proof(serde_json::json!({
            "schema_version": 1,
            "activation_id": fixture.activation_id,
            "candidate_target": format!("activations/{}", fixture.activation_id),
            "projection_generation": 7,
            "delivery_etag": format!("\"sha256-{}\"", "b".repeat(64)),
            "agent_pid": u32::MAX,
            "state": "committed",
            "committed_at_unix": 1_787_350_000_u64
        }));
        assert_eq!(
            verified_local_runtime_state(&fixture.state, &fixture.run).unwrap(),
            "running"
        );

        // A peer that does not own any currently selected route may be down
        // without forcing working SD-WAN routes onto the fallback path.
        fixture.write_status(serde_json::json!({
            "schema_version": 3,
            "generation": 7,
            "pid": std::process::id(),
            "lifecycle": "active",
            "configured_peers": 2,
            "active_peers": 1,
            "required_route_owners": 1,
            "ready_route_owners": 1,
            "fail_open_required": false,
            "steering_suspended": false,
            "last_error_code": null
        }));
        assert_eq!(
            verified_local_runtime_state(&fixture.state, &fixture.run).unwrap(),
            "running"
        );

        fixture.write_status(serde_json::json!({
            "schema_version": 3,
            "generation": 7,
            "pid": std::process::id(),
            "lifecycle": "active",
            "configured_peers": 2,
            "active_peers": 1,
            "required_route_owners": 1,
            "ready_route_owners": 1,
            "fail_open_required": false,
            "steering_suspended": true,
            "last_error_code": null
        }));
        assert_eq!(
            verified_local_runtime_state(&fixture.state, &fixture.run).unwrap(),
            "reconnecting"
        );

        fixture.write_status(serde_json::json!({
            "schema_version": 3,
            "generation": 7,
            "pid": std::process::id(),
            "lifecycle": "active",
            "configured_peers": 2,
            "active_peers": 1,
            "required_route_owners": 2,
            "ready_route_owners": 1,
            "fail_open_required": false,
            "last_error_code": null
        }));
        fixture.assert_not_running();

        fixture.write_status(serde_json::json!({
            "schema_version": 3,
            "generation": 7,
            "pid": std::process::id(),
            "lifecycle": "active",
            "configured_peers": 2,
            "active_peers": 2,
            "required_route_owners": 2,
            "ready_route_owners": 1,
            "fail_open_required": false,
            "last_error_code": null
        }));
        fixture.assert_not_running();

        fixture.write_status(serde_json::json!({
            "schema_version": 3,
            "generation": 7,
            "pid": std::process::id(),
            "lifecycle": "active",
            "configured_peers": 0,
            "active_peers": 0,
            "required_route_owners": 0,
            "ready_route_owners": 0,
            "fail_open_required": false,
            "last_error_code": null
        }));
        fixture.assert_not_running();
    }

    #[test]
    #[cfg(unix)]
    fn active_pointer_and_proof_are_fail_closed() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let fixture = active_contract_fixture();
        fs::remove_file(fixture.state.join("active")).unwrap();
        fs::write(
            fixture.state.join("active"),
            format!("activations/{}", fixture.activation_id),
        )
        .unwrap();
        fixture.assert_not_running();

        fs::remove_file(fixture.state.join("active")).unwrap();
        symlink(
            Path::new("..")
                .join("activations")
                .join(&fixture.activation_id),
            fixture.state.join("active"),
        )
        .unwrap();
        fixture.assert_not_running();

        fs::remove_file(fixture.state.join("active")).unwrap();
        symlink(
            Path::new("activations").join(&fixture.activation_id),
            fixture.state.join("active"),
        )
        .unwrap();
        fs::remove_file(fixture.proof_path()).unwrap();
        fixture.assert_not_running();

        fixture.write_proof(serde_json::json!({
            "schema_version": 1,
            "activation_id": fixture.activation_id,
            "candidate_target": format!("activations/{}", fixture.activation_id),
            "projection_generation": 7,
            "delivery_etag": format!("\"sha256-{}\"", "b".repeat(64)),
            "agent_pid": std::process::id(),
            "state": "committed",
            "committed_at_unix": 1_787_350_000_u64
        }));
        fs::set_permissions(fixture.proof_path(), fs::Permissions::from_mode(0o644)).unwrap();
        fixture.assert_not_running();

        fs::remove_file(fixture.proof_path()).unwrap();
        symlink(
            fixture.activation.join("activation-v1.json"),
            fixture.proof_path(),
        )
        .unwrap();
        fixture.assert_not_running();
    }

    #[test]
    #[cfg(unix)]
    fn proof_descriptor_generation_and_process_must_match() {
        let fixture = active_contract_fixture();
        let valid = serde_json::json!({
            "schema_version": 1,
            "activation_id": fixture.activation_id,
            "candidate_target": format!("activations/{}", fixture.activation_id),
            "projection_generation": 7,
            "delivery_etag": format!("\"sha256-{}\"", "b".repeat(64)),
            "agent_pid": std::process::id(),
            "state": "committed",
            "committed_at_unix": 1_787_350_000_u64
        });
        for (field, value) in [
            ("activation_id", serde_json::json!("d".repeat(64))),
            (
                "candidate_target",
                serde_json::json!(format!("activations/{}", "d".repeat(64))),
            ),
            ("projection_generation", serde_json::json!(8)),
            (
                "delivery_etag",
                serde_json::json!(format!("\"sha256-{}\"", "d".repeat(64))),
            ),
            ("state", serde_json::json!("preparing")),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            fixture.write_proof(invalid);
            fixture.assert_not_running();
        }
        let mut unknown = valid;
        unknown["unknown"] = serde_json::json!(true);
        fixture.write_proof(unknown);
        fixture.assert_not_running();
    }

    #[test]
    #[cfg(unix)]
    fn descriptor_identity_and_generation_are_bound_to_active_proof() {
        let fixture = active_contract_fixture();
        let descriptor_path = fixture.activation.join("activation-v1.json");
        let valid: serde_json::Value =
            serde_json::from_slice(&fs::read(&descriptor_path).unwrap()).unwrap();

        let mut wrong_id = valid.clone();
        wrong_id["activation_id"] = serde_json::json!("d".repeat(64));
        atomic_json(&descriptor_path, &wrong_id, 0o600).unwrap();
        fixture.assert_not_running();

        let mut wrong_generation = valid.clone();
        wrong_generation["projection_generation"] = serde_json::json!(8);
        atomic_json(&descriptor_path, &wrong_generation, 0o600).unwrap();
        fixture.assert_not_running();

        let mut wrong_delivery = valid;
        wrong_delivery["delivery_etag"] =
            serde_json::json!(format!("\"sha256-{}\"", "d".repeat(64)));
        atomic_json(&descriptor_path, &wrong_delivery, 0o600).unwrap();
        fixture.assert_not_running();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn live_process_owned_by_another_account_is_not_trusted() {
        use std::os::unix::{fs::MetadataExt, process::CommandExt};

        let fixture = active_contract_fixture();
        let state_uid = fs::symlink_metadata(&fixture.state).unwrap().uid();
        let init_uid = fs::metadata("/proc/1").unwrap().uid();
        if init_uid != state_uid {
            assert!(!process_is_alive_and_owned_by_state(1, &fixture.state).unwrap());
            return;
        }

        if unsafe { nix::libc::geteuid() } == 0 {
            let mut child = ProcessCommand::new("sleep");
            child.arg("30");
            child.uid(65_534);
            let mut child = child.spawn().unwrap();
            assert!(!process_is_alive_and_owned_by_state(child.id(), &fixture.state).unwrap());
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    #[test]
    #[cfg(unix)]
    fn core_exit_generation_and_failure_state_revoke_running() {
        let fixture = active_contract_fixture();
        let valid = serde_json::json!({
            "schema_version": 3,
            "generation": 7,
            "pid": std::process::id(),
            "lifecycle": "active",
            "configured_peers": 2,
            "active_peers": 2,
            "required_route_owners": 2,
            "ready_route_owners": 2,
            "fail_open_required": false,
            "last_error_code": null
        });
        for (field, value) in [
            ("generation", serde_json::json!(8)),
            ("pid", serde_json::json!(u32::MAX)),
            ("lifecycle", serde_json::json!("starting")),
            ("lifecycle", serde_json::json!("stopping")),
            ("lifecycle", serde_json::json!("stopped")),
            ("lifecycle", serde_json::json!("failed")),
            ("lifecycle", serde_json::json!("degraded")),
            ("fail_open_required", serde_json::json!(true)),
            ("last_error_code", serde_json::json!("route_owner_failed")),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            fixture.write_status(invalid);
            fixture.assert_not_running();
        }
    }

    #[test]
    #[cfg(unix)]
    fn legacy_shared_status_and_partial_withdrawal_cannot_report_running() {
        let fixture = active_contract_fixture();
        let legacy = fs::read(&fixture.status).unwrap();
        fs::remove_file(&fixture.status).unwrap();
        fs::write(fixture.run.join("sdwan-status.json"), legacy).unwrap();
        fixture.assert_not_running();

        fs::remove_file(fixture.state.join("active")).unwrap();
        fixture.assert_not_running();

        std::os::unix::fs::symlink(
            Path::new("activations").join(&fixture.activation_id),
            fixture.state.join("active"),
        )
        .unwrap();
        fs::remove_file(fixture.proof_path()).unwrap();
        fixture.assert_not_running();
    }

    #[test]
    #[cfg(unix)]
    fn promotion_publishes_durable_proof_and_withdrawal_revokes_it() {
        use std::os::unix::fs::PermissionsExt;

        let (directory, activation_id) = activation_outcome_fixture("committed", None, 7);
        let outcome = read_activation_ready_receipt(directory.path())
            .unwrap()
            .unwrap();
        promote_committed_activation(directory.path(), &outcome).unwrap();
        let proof = directory.path().join("active-activation-v1.json");
        let metadata = fs::symlink_metadata(&proof).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&proof).unwrap()).unwrap();
        assert_eq!(value["activation_id"], activation_id);
        assert_eq!(
            value["candidate_target"],
            format!("activations/{activation_id}")
        );
        assert_eq!(value["projection_generation"], 7);
        assert_eq!(
            value["delivery_etag"],
            format!("\"sha256-{}\"", "b".repeat(64))
        );

        request_local_activation_withdrawal(directory.path()).unwrap();
        assert!(directory.path().join("active").exists());
        assert!(proof.exists());
        assert!(directory.path().join("withdrawal-request-v1.json").exists());
    }

    #[test]
    #[cfg(unix)]
    fn exited_agent_receipt_does_not_block_cloud_reconciliation() {
        let (directory, _) = activation_outcome_fixture("committed", None, 7);
        let path = directory.path().join("activation-ready-v1.json");
        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let pid = child.id();
        child.wait().unwrap();
        let mut receipt: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        receipt["agent_pid"] = serde_json::json!(pid);
        atomic_json(&path, &receipt, 0o600).unwrap();
        assert!(read_activation_ready_receipt(directory.path())
            .unwrap()
            .is_none());
        assert!(directory.path().join("candidate").exists());
        assert!(
            path.exists(),
            "do not delete a potentially replaced receipt"
        );
    }

    #[test]
    fn explicit_public_endpoint_has_priority_over_environment() {
        let explicit = "203.0.113.7:18443".parse().unwrap();
        let args = args(PathBuf::from("state"), true, vec![explicit]);
        assert_eq!(
            effective_public_endpoints(&args, Some(OsStr::new("not-an-endpoint"))).unwrap(),
            vec![explicit]
        );
    }

    #[test]
    fn server_public_endpoint_uses_one_valid_environment_value() {
        let args = args(PathBuf::from("state"), true, Vec::new());
        assert_eq!(
            effective_public_endpoints(&args, Some(OsStr::new("[2001:db8::7]:18443"))).unwrap(),
            vec!["[2001:db8::7]:18443".parse().unwrap()]
        );
        let error = effective_public_endpoints(
            &args,
            Some(OsStr::new("203.0.113.7:18443,203.0.113.8:18443")),
        )
        .unwrap_err();
        assert!(error.to_string().contains("exactly one IP:PORT endpoint"));
    }

    #[test]
    fn invalid_or_non_concrete_server_public_endpoint_is_rejected() {
        let args = args(PathBuf::from("state"), true, Vec::new());
        assert!(
            effective_public_endpoints(&args, Some(OsStr::new("0.0.0.0:18443")))
                .unwrap_err()
                .to_string()
                .contains("concrete IP address")
        );
        assert!(
            effective_public_endpoints(&args, Some(OsStr::new("203.0.113.7:0")))
                .unwrap_err()
                .to_string()
                .contains("non-zero port")
        );
    }

    #[test]
    fn client_mode_ignores_server_public_endpoint_environment() {
        let args = args(PathBuf::from("state"), false, Vec::new());
        assert!(
            effective_public_endpoints(&args, Some(OsStr::new("not-an-endpoint")))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn server_without_public_endpoint_publishes_waiting_status_before_identity_access() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let state_dir = directory.path().join("state");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let args = args(state_dir.clone(), true, Vec::new());

        sync_once_with_public_endpoint_env(&args, None).unwrap();

        let status: serde_json::Value =
            serde_json::from_slice(&fs::read(state_dir.join("cloud-sync-status-v1.json")).unwrap())
                .unwrap();
        assert_eq!(status["state"], "waiting_for_public_endpoint");
        assert_eq!(status["error_code"], "public_endpoint_required");
        assert!(!state_dir.join("sync-state-v1.json").exists());
        assert!(!state_dir.join("transport-identity-state-v1.json").exists());
        assert!(!state_dir.join("candidate").exists());
    }

    fn identity() -> DeviceIdentity {
        DeviceIdentity {
            schema_version: 1,
            cloud_address: "https://cloud.example.test".into(),
            organization_id: Uuid::from_bytes([1; 16]),
            tenant_id: Some(Uuid::from_bytes([2; 16])),
            site_id: Some(Uuid::from_bytes([5; 16])),
            display_name: Some("Router".into()),
            device_id: Uuid::from_bytes([3; 16]),
            device_key_id: Uuid::from_bytes([4; 16]),
            not_after: "2030-01-01T00:00:00Z".into(),
        }
    }

    fn runtime_profile() -> RuntimeProfile {
        RuntimeProfile {
            organization_id: Uuid::from_bytes([1; 16]),
            organization_name: "Candy".into(),
            tenant_id: Uuid::from_bytes([2; 16]),
            tenant_name: "Office".into(),
            device_id: Uuid::from_bytes([3; 16]),
            device_key_id: Uuid::from_bytes([4; 16]),
            device_name: "Router".into(),
            site_id: Some(Uuid::from_bytes([5; 16])),
            site_name: Some("Hangzhou office".into()),
            segment_id: Some(Uuid::from_bytes([6; 16])),
            segment_name: Some("Office network".into()),
            attachment_id: Some(Uuid::from_bytes([7; 16])),
            peer_sites: vec![RuntimePeerSiteProfile {
                site_id: Uuid::from_bytes([20; 16]),
                site_name: "Shanghai office".into(),
            }],
        }
    }

    #[test]
    fn runtime_profile_must_match_authenticated_identity() {
        let identity = identity();
        let mut profile = runtime_profile();
        validate_runtime_profile(&profile, &identity).unwrap();
        profile.device_id = Uuid::new_v4();
        assert!(validate_runtime_profile(&profile, &identity).is_err());
    }

    #[test]
    fn accepts_legacy_identity_without_display_name() {
        let legacy = serde_json::json!({
            "schema_version": 1,
            "cloud_address": "https://cloud.example.test",
            "organization_id": "01010101-0101-0101-0101-010101010101",
            "tenant_id": "02020202-0202-0202-0202-020202020202",
            "site_id": "05050505-0505-0505-0505-050505050505",
            "device_id": "03030303-0303-0303-0303-030303030303",
            "device_key_id": "04040404-0404-0404-0404-040404040404",
            "not_after": "2030-01-01T00:00:00Z"
        });
        let identity: DeviceIdentity = serde_json::from_value(legacy).unwrap();
        assert_eq!(identity.display_name, None);
        validate_identity(&identity).unwrap();
    }

    #[test]
    fn legacy_cloud_configuration_defaults_to_immediate_commit() {
        let mut value = serde_json::to_value(configuration()).unwrap();
        value.as_object_mut().unwrap().remove("activation_phase");
        let parsed: RuntimeConfiguration = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.activation_phase, "commit");
    }

    fn configuration() -> RuntimeConfiguration {
        RuntimeConfiguration {
            schema_version: 1,
            activation_phase: "commit".into(),
            projection_publication_id: Uuid::from_bytes([8; 16]),
            projection_id: Uuid::from_bytes([9; 16]),
            segment_id: Uuid::from_bytes([6; 16]),
            attachment_id: Uuid::from_bytes([7; 16]),
            segment_generation: 4,
            projection_generation: 5,
            projection_content_hash: "11".repeat(32),
            route_signing_key_id: "route-1".into(),
            route_signing_public_key: "22".repeat(32),
            segment_snapshot: "AA".into(),
            site_projection: "AA".into(),
            peer_projection_catalog: Vec::new(),
            compatibility_generations: Vec::new(),
            grant_verification_keys: Vec::new(),
        }
    }

    fn compatibility_generation() -> RuntimeCompatibilityGeneration {
        RuntimeCompatibilityGeneration {
            segment_generation: 3,
            segment_content_hash: "55".repeat(32),
            segment_snapshot: URL_SAFE_NO_PAD.encode(b"compatibility-segment"),
            peer_projection_catalog: vec![RuntimePeerProjection {
                projection_id: Uuid::from_bytes([10; 16]),
                projection_generation: 4,
                projection_content_hash: "66".repeat(32),
                site_projection: URL_SAFE_NO_PAD.encode(b"compatibility-peer"),
            }],
        }
    }

    fn compatibility_report(
        configuration: &RuntimeConfiguration,
        generation: &RuntimeCompatibilityGeneration,
    ) -> VerifiedControlReport {
        let projection = &generation.peer_projection_catalog[0];
        let now = unix_now().unwrap();
        VerifiedControlReport {
            schema_version: 1,
            ok: true,
            tenant_id: identity().tenant_id.unwrap().simple().to_string(),
            segment_id: configuration.segment_id.simple().to_string(),
            site_id: Uuid::from_bytes([12; 16]).simple().to_string(),
            attachment_id: Uuid::from_bytes([13; 16]).simple().to_string(),
            projection_id: projection.projection_id.simple().to_string(),
            device_id: Uuid::from_bytes([14; 16]).simple().to_string(),
            device_key_id: Uuid::from_bytes([15; 16]).simple().to_string(),
            segment_generation: generation.segment_generation,
            segment_content_hash: Some(generation.segment_content_hash.clone()),
            segment_not_before: Some(now.saturating_sub(1)),
            segment_stale_until: Some(now + 60),
            projection_generation: projection.projection_generation,
            projection_content_hash: projection.projection_content_hash.clone(),
            projection_not_before: Some(now.saturating_sub(1)),
            projection_stale_until: Some(now + 60),
        }
    }

    fn discovery() -> DiscoveredControlReport {
        DiscoveredControlReport {
            schema_version: 1,
            ok: true,
            tenant_id: "02".repeat(16),
            segment_id: "06".repeat(16),
            site_id: "05".repeat(16),
            attachment_id: "07".repeat(16),
            device_id: "03".repeat(16),
            device_key_id: "04".repeat(16),
            segment_generation: 4,
            projection_generation: 5,
            route_policy: CorePolicyRef {
                policy_id: "09".repeat(16),
                generation: 5,
                content_hash: "11".repeat(32),
            },
            netd: DiscoveredNetd {
                table_id: 100,
                overlay_router_ipv4: "10.250.0.1".into(),
                max_inner_mtu: 1180,
                local_prefixes: vec!["10.0.0.0/24".into()],
                remote_routes: vec![DiscoveredRoute {
                    destination: "10.1.0.0/24".into(),
                    kind: "remote".into(),
                    owner_attachment_ids: vec!["12".repeat(16)],
                }],
                underlay_ipv4_exclusions: vec!["198.51.100.1/32".into()],
            },
            outbound_candidates: Vec::new(),
            inbound_expected: Vec::new(),
        }
    }

    fn product_core_status() -> CoreRuntimeStatus {
        CoreRuntimeStatus {
            schema_version: 3,
            generation: 5,
            policy_generation: 6,
            pid: std::process::id(),
            lifecycle: "active".into(),
            dataplane_phase: Some("data_plane_active".into()),
            configured_peers: 1,
            active_peers: 1,
            required_route_owners: 1,
            ready_route_owners: 1,
            failed_prefixes: Vec::new(),
            fail_open_required: false,
            steering_suspended: false,
            last_error_code: None,
            last_error_detail: None,
            counters: CorePacketCounters::default(),
            paths: vec![CorePathStatus {
                peer_attachment_id: "12".repeat(16),
                candidate_id: Some("13".repeat(16)),
                path_kind: "direct".into(),
                transport: "quic_udp".into(),
                connection_epoch: 1,
                rtt_micros: 10_000,
                rtt_variance_micros: 1_000,
                rtt_sample_count: 2,
                tx_bytes: 1,
                rx_bytes: 1,
                sent_packets: 1,
                lost_packets: 0,
                congestion_window_bytes: 12_000,
                path_mtu: 1_280,
                reconnects: 0,
                path_changes: 0,
                transport_mode: Some("stream_primary".into()),
                route_generation: Some(5),
                congestion_state: Some("normal".into()),
                stream_count: Some(1),
                ready_streams: Some(1),
                probe_misses: Some(0),
                queue_depth: Some(0),
                queue_limit: Some(1024),
                last_ack_seq: Some(1),
                streams: Vec::new(),
            }],
            reconnects: 0,
            path_changes: 0,
            transport_mode: Some("stream_primary".into()),
        }
    }

    #[test]
    fn historical_failed_paths_preserve_diagnostics_without_claiming_readiness() {
        let mut status = product_core_status();
        status.configured_peers = 2;
        let mut failed = product_core_status().paths.remove(0);
        failed.peer_attachment_id = "34".repeat(16);
        failed.ready_streams = Some(0);
        status.paths.push(failed);
        assert!(valid_core_status_metadata(&status).unwrap());
        status.lifecycle = "failed".into();
        status.active_peers = 0;
        status.ready_route_owners = 0;
        status.fail_open_required = true;
        status.paths[0].ready_streams = Some(0);
        assert!(valid_core_status_metadata(&status).unwrap());
        assert!(!core_data_plane_ready(&status));
        status.paths[0].ready_streams = Some(1);
        assert!(validate_core_path_status(&status).is_ok());
        assert!(!core_data_plane_ready(&status));
    }

    #[test]
    fn historical_path_validation_keeps_bounds_duplicates_and_legacy_contract() {
        let mut status = product_core_status();
        status.active_peers = 0;
        status.ready_route_owners = 0;
        // A transport stream may stay ready while its peer is temporarily
        // excluded from route ownership during a policy-generation probe.
        assert!(valid_core_status_metadata(&status).unwrap());
        status.paths[0].ready_streams = None;
        assert!(valid_core_status_metadata(&status).unwrap());
        status.active_peers = 1;
        status.paths[0].ready_streams = Some(1);
        status.configured_peers = 2;
        let mut second_path = product_core_status().paths.remove(0);
        second_path.peer_attachment_id = "34".repeat(16);
        status.paths.push(second_path);
        assert!(valid_core_status_metadata(&status).unwrap());
        status.paths[1].peer_attachment_id = status.paths[0].peer_attachment_id.clone();
        assert!(validate_core_path_status(&status).is_err());
    }

    #[test]
    fn product_projection_exposes_verified_network_and_per_peer_path() {
        let mut discovery = discovery();
        discovery.outbound_candidates.push(DiscoveredCandidate {
            candidate_id: "13".repeat(16),
            peer_site_id: "14".repeat(16),
            peer_attachment_id: "12".repeat(16),
            kind: "direct".into(),
            priority: 10,
            endpoint: "203.0.113.8:8443".into(),
            node_pool_id: "15".repeat(16),
            transport_node_id: "16".repeat(16),
            transport_node_key_id: "17".repeat(16),
            server_name: "peer.example.test".into(),
            server_cert_sha256: "18".repeat(32),
            transport_preset: "current".into(),
            authorization: CorePolicyRef {
                policy_id: "19".repeat(16),
                generation: 1,
                content_hash: "20".repeat(32),
            },
        });
        discovery.netd.remote_routes.push(DiscoveredRoute {
            destination: "0.0.0.0/0".into(),
            kind: "remote-egress".into(),
            owner_attachment_ids: vec!["12".repeat(16)],
        });
        let control = VerifiedProductControl {
            site_id: canonical_uuid_hex(&discovery.site_id).unwrap(),
            site_name: Some("Hangzhou office".into()),
            segment_id: canonical_uuid_hex(&discovery.segment_id).unwrap(),
            segment_name: Some("Office network".into()),
            peer_site_names: BTreeMap::from([(
                canonical_uuid_hex(&"14".repeat(16)).unwrap(),
                "Shanghai office".into(),
            )]),
            discovery,
        };
        let mut status = product_core_status();
        let mut document = serde_json::json!({
            "schema_version": 1,
            "runtime": {"state": "running"},
            "site": null,
            "segment": null,
            "tun": {"state": "unavailable", "full_duplex": null},
            "peers": [],
            "path": null
        });
        project_product_network_status(&mut document, "running", &control, Some(&status)).unwrap();
        assert_eq!(
            document["site"]["id"],
            "05050505-0505-0505-0505-050505050505"
        );
        assert_eq!(
            document["segment"]["id"],
            "06060606-0606-0606-0606-060606060606"
        );
        assert_eq!(document["site"]["name"], "Hangzhou office");
        assert_eq!(document["segment"]["name"], "Office network");
        assert_eq!(document["tun"]["state"], "running");
        assert_eq!(document["tun"]["full_duplex"], true);
        assert_eq!(document["peers"][0]["state"], "running");
        assert_eq!(document["peers"][0]["name"], "Shanghai office");
        assert_eq!(document["peers"][0]["path"]["kind"], "direct");
        assert_eq!(document["path"]["kind"], "direct");
        assert_eq!(document["egress"]["remote"]["state"], "running");
        assert_eq!(document["egress"]["remote"]["route_count"], 1);
        assert_eq!(document["egress"]["remote"]["peer_count"], 1);
        assert_eq!(
            document["egress"]["remote"]["id"],
            "12121212-1212-1212-1212-121212121212"
        );
        assert_eq!(document["egress"]["remote"]["name"], "Shanghai office");
        assert_eq!(document["policies"][0]["source"], "cloud");
        assert_eq!(document["policies"][0]["destination"], "0.0.0.0/0");
        assert_eq!(document["policies"][0]["action"], "remote-egress");
        assert_eq!(document["policies"][0]["state"], "applied");

        status.configured_peers = 2;
        status.active_peers = 1;
        let mut partial_peer_document = serde_json::json!({});
        project_product_network_status(
            &mut partial_peer_document,
            "running",
            &control,
            Some(&status),
        )
        .unwrap();
        assert_eq!(partial_peer_document["tun"]["state"], "running");
        assert_eq!(
            partial_peer_document["egress"]["remote"]["state"],
            "running"
        );

        status.steering_suspended = true;
        let mut suspended_document = serde_json::json!({});
        project_product_network_status(
            &mut suspended_document,
            "reconnecting",
            &control,
            Some(&status),
        )
        .unwrap();
        assert_eq!(suspended_document["tun"]["state"], "reconnecting");
        assert_eq!(
            suspended_document["egress"]["remote"]["state"],
            "reconnecting"
        );
        assert_eq!(suspended_document["policies"][0]["state"], "inactive");
    }

    #[test]
    fn product_projection_rejects_core_path_outside_verified_control() {
        let control = VerifiedProductControl {
            site_id: "05050505-0505-0505-0505-050505050505".into(),
            site_name: None,
            segment_id: "06060606-0606-0606-0606-060606060606".into(),
            segment_name: None,
            peer_site_names: BTreeMap::new(),
            discovery: discovery(),
        };
        let status = product_core_status();
        let mut document = serde_json::json!({});
        assert!(
            project_product_network_status(&mut document, "running", &control, Some(&status))
                .unwrap_err()
                .to_string()
                .contains("absent from verified control discovery")
        );
    }

    #[test]
    fn product_projection_without_bound_core_status_fails_closed() {
        let mut discovery = discovery();
        discovery.outbound_candidates.push(DiscoveredCandidate {
            candidate_id: "13".repeat(16),
            peer_site_id: "14".repeat(16),
            peer_attachment_id: "12".repeat(16),
            kind: "direct".into(),
            priority: 10,
            endpoint: "203.0.113.8:8443".into(),
            node_pool_id: "15".repeat(16),
            transport_node_id: "16".repeat(16),
            transport_node_key_id: "17".repeat(16),
            server_name: "peer.example.test".into(),
            server_cert_sha256: "18".repeat(32),
            transport_preset: "current".into(),
            authorization: CorePolicyRef {
                policy_id: "19".repeat(16),
                generation: 1,
                content_hash: "20".repeat(32),
            },
        });
        let control = VerifiedProductControl {
            site_id: "05050505-0505-0505-0505-050505050505".into(),
            site_name: None,
            segment_id: "06060606-0606-0606-0606-060606060606".into(),
            segment_name: None,
            peer_site_names: BTreeMap::new(),
            discovery,
        };
        let mut document = serde_json::json!({});
        project_product_network_status(&mut document, "running", &control, None).unwrap();
        assert_eq!(document["tun"]["state"], "fail-open");
        assert_eq!(document["tun"]["full_duplex"], false);
        assert_eq!(document["peers"][0]["state"], "unavailable");
        assert!(document["path"].is_null());
    }

    #[test]
    fn clearing_product_projection_removes_stale_network_identity() {
        let mut document = serde_json::json!({
            "site": {"id": "stale"},
            "segment": {"id": "stale"},
            "tun": {"state": "running", "full_duplex": true},
            "peers": [{"id": "stale"}],
            "path": {"kind": "direct"},
            "egress": {"local": {"name": "stale"}, "remote": {"name": "stale"}},
            "dns": {"state": "running"}
        });
        clear_product_network_status(&mut document).unwrap();
        assert!(document["site"].is_null());
        assert!(document["segment"].is_null());
        assert_eq!(document["tun"]["state"], "unavailable");
        assert!(document["peers"].as_array().unwrap().is_empty());
        assert!(document["path"].is_null());
        assert!(document["egress"]["local"].is_null());
        assert!(document["egress"]["remote"].is_null());
        assert_eq!(document["dns"]["state"], "unavailable");
    }

    #[test]
    fn active_peer_inputs_are_bound_to_the_verified_catalog() {
        let root = tempfile::tempdir().unwrap();
        let peers = root.path().join("peer-projections");
        fs::create_dir(&peers).unwrap();
        let catalog = vec![RuntimePeerProjection {
            projection_id: Uuid::from_bytes([10; 16]),
            projection_generation: 7,
            projection_content_hash: "33".repeat(32),
            site_projection: URL_SAFE_NO_PAD.encode(b"signed-peer"),
        }];
        let decoded = decode_peer_projections(&catalog).unwrap();
        let peer_path = peers.join(format!(
            "{}-{}.projection",
            catalog[0].projection_id.simple(),
            catalog[0].projection_generation
        ));
        atomic_bytes(&peer_path, &decoded[0], 0o600).unwrap();
        verify_active_peer_projections(root.path(), &catalog, &decoded).unwrap();

        atomic_bytes(&peer_path, b"different-signed-peer", 0o600).unwrap();
        assert!(
            verify_active_peer_projections(root.path(), &catalog, &decoded)
                .unwrap_err()
                .to_string()
                .contains("active Core Peer input")
        );
    }

    #[test]
    #[cfg(unix)]
    fn active_product_control_is_bound_to_delivery_and_core_inputs() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(state.join("identity")).unwrap();
        atomic_json(
            &state.join("identity/device-identity-v1.json"),
            &identity(),
            0o600,
        )
        .unwrap();
        atomic_json(&state.join("profile-v1.json"), &runtime_profile(), 0o600).unwrap();

        let mut configuration = configuration();
        configuration.segment_snapshot = URL_SAFE_NO_PAD.encode(b"signed-segment");
        configuration.site_projection = URL_SAFE_NO_PAD.encode(b"signed-site");
        let segment = decode_envelope(&configuration.segment_snapshot, "segment").unwrap();
        let projection = decode_envelope(&configuration.site_projection, "projection").unwrap();
        let objects = configuration_objects_digest(&segment, &projection, &[], &[], &[], &[]);
        let delivery = configuration_delivery_digest(&configuration, &objects).unwrap();
        let generation = state.join("generations").join(&delivery);
        fs::create_dir_all(&generation).unwrap();
        atomic_json(
            &generation.join("configuration-v1.json"),
            &configuration,
            0o600,
        )
        .unwrap();
        let mut discovery = discovery();
        discovery.netd.table_id = 20_001;
        atomic_json(&generation.join("discovery-v1.json"), &discovery, 0o600).unwrap();

        let activation_id = "ab".repeat(32);
        let activation = state.join("activations").join(&activation_id);
        fs::create_dir_all(&activation).unwrap();
        atomic_bytes(&activation.join("segment.snapshot"), &segment, 0o600).unwrap();
        atomic_bytes(&activation.join("site.projection"), &projection, 0o600).unwrap();
        atomic_json(
            &activation.join("activation-v1.json"),
            &ActivationDescriptor {
                schema_version: 1,
                activation_id: activation_id.clone(),
                delivery_etag: format!("\"sha256-{delivery}\""),
                delivery_sha256: delivery.clone(),
                projection_publication_id: configuration.projection_publication_id,
                projection_content_hash: configuration.projection_content_hash.clone(),
                segment_generation: configuration.segment_generation,
                projection_generation: configuration.projection_generation,
                core_role: "client_sdwan".into(),
                core_config: "core.toml".into(),
                netd_declaration: "declaration.json".into(),
                grant_refresh_after_unix: 0,
                grant_expires_at_unix: 0,
            },
            0o600,
        )
        .unwrap();
        let target = Path::new("activations").join(&activation_id);
        symlink(&target, state.join("active")).unwrap();
        atomic_json(
            &state.join("active-activation-v1.json"),
            &ActiveActivationProof {
                schema_version: 1,
                activation_id: activation_id.clone(),
                candidate_target: target.to_str().unwrap().into(),
                projection_generation: configuration.projection_generation,
                delivery_etag: format!("\"sha256-{delivery}\""),
                agent_pid: std::process::id(),
                state: "committed".into(),
                committed_at_unix: 1,
            },
            0o600,
        )
        .unwrap();

        let control = read_active_product_control(&state, Some(&activation_id))
            .unwrap()
            .unwrap();
        assert_eq!(control.site_id, "05050505-0505-0505-0505-050505050505");
        assert_eq!(control.site_name.as_deref(), Some("Hangzhou office"));
        assert_eq!(control.segment_id, "06060606-0606-0606-0606-060606060606");
        assert_eq!(control.segment_name.as_deref(), Some("Office network"));
        assert_eq!(
            control
                .peer_site_names
                .get("14141414-1414-1414-1414-141414141414")
                .map(String::as_str),
            Some("Shanghai office")
        );

        atomic_bytes(
            &activation.join("site.projection"),
            b"different-signed-site",
            0o600,
        )
        .unwrap();
        assert!(read_active_product_control(&state, Some(&activation_id))
            .unwrap_err()
            .to_string()
            .contains("active Core inputs"));
    }

    #[test]
    fn delivery_digest_matches_cloud_domain_separation() {
        let mut configuration = configuration();
        configuration.peer_projection_catalog = vec![RuntimePeerProjection {
            projection_id: Uuid::from_bytes([10; 16]),
            projection_generation: 7,
            projection_content_hash: "33".repeat(32),
            site_projection: URL_SAFE_NO_PAD.encode([4, 5]),
        }];
        configuration.grant_verification_keys = vec![RuntimeGrantVerificationKey {
            key_id: "grant-1".into(),
            ed25519_public_key: "44".repeat(32),
            issuer_id: Uuid::from_bytes([11; 16]),
            environment_id: Uuid::from_bytes([12; 16]),
        }];
        validate_configuration(&configuration, &identity()).unwrap();
        let peers = decode_peer_projections(&configuration.peer_projection_catalog).unwrap();
        let objects = configuration_objects_digest(
            &[1, 2, 3],
            &[4, 5],
            &configuration.peer_projection_catalog,
            &peers,
            &[],
            &[],
        );
        let first = configuration_delivery_digest(&configuration, &objects).unwrap();
        configuration.route_signing_key_id = "route-2".into();
        let second = configuration_delivery_digest(&configuration, &objects).unwrap();
        assert_ne!(first, second);
        assert_eq!(first.len(), 64);

        configuration.compatibility_generations = vec![compatibility_generation()];
        let decoded =
            decode_compatibility_generations(&configuration.compatibility_generations).unwrap();
        let with_compatibility = configuration_objects_digest(
            &[1, 2, 3],
            &[4, 5],
            &configuration.peer_projection_catalog,
            &peers,
            &configuration.compatibility_generations,
            &decoded,
        );
        assert_ne!(objects, with_compatibility);
    }

    #[test]
    fn compatibility_catalog_accepts_bounded_ordered_exact_retained_generations() {
        let identity = identity();
        let mut configuration = configuration();
        configuration.compatibility_generations = vec![compatibility_generation()];
        validate_configuration(&configuration, &identity).unwrap();

        configuration.compatibility_generations[0].segment_generation = 2;
        validate_configuration(&configuration, &identity).unwrap();
        let mut newer = compatibility_generation();
        newer.peer_projection_catalog[0].projection_id = Uuid::new_v4();
        configuration.compatibility_generations.push(newer);
        validate_configuration(&configuration, &identity).unwrap();
        configuration.compatibility_generations.reverse();
        assert!(validate_configuration(&configuration, &identity).is_err());
        configuration.compatibility_generations = vec![compatibility_generation()];
        configuration.compatibility_generations[0].segment_generation = 4;
        assert!(validate_configuration(&configuration, &identity).is_err());
        configuration.compatibility_generations[0].segment_generation = 3;
        configuration.compatibility_generations[0]
            .peer_projection_catalog
            .clear();
        assert!(validate_configuration(&configuration, &identity).is_err());

        let generation = compatibility_generation();
        configuration.compatibility_generations = vec![generation.clone(), generation];
        assert!(validate_configuration(&configuration, &identity).is_err());
    }

    #[test]
    fn compatibility_catalog_enforces_generation_and_total_policy_bounds() {
        let mut configuration = configuration();
        configuration.segment_generation = 100;
        configuration.compatibility_generations = (1..=32)
            .map(|generation| {
                let mut catalog = compatibility_generation();
                catalog.segment_generation = generation;
                catalog.peer_projection_catalog[0].projection_id =
                    Uuid::from_u128(generation as u128);
                catalog
            })
            .collect();
        validate_compatibility_generations(&configuration).unwrap();
        let mut extra = compatibility_generation();
        extra.segment_generation = 33;
        extra.peer_projection_catalog[0].projection_id = Uuid::from_u128(33);
        configuration.compatibility_generations.push(extra);
        assert!(validate_compatibility_generations(&configuration).is_err());

        configuration.compatibility_generations.truncate(1);
        let template =
            configuration.compatibility_generations[0].peer_projection_catalog[0].clone();
        configuration.compatibility_generations[0].peer_projection_catalog = (1..=4096)
            .map(|id| RuntimePeerProjection {
                projection_id: Uuid::from_u128(id),
                ..template.clone()
            })
            .collect();
        validate_compatibility_generations(&configuration).unwrap();
        configuration.peer_projection_catalog = (1..=4096)
            .map(|id| RuntimePeerProjection {
                projection_id: Uuid::from_u128(id),
                ..template.clone()
            })
            .collect();
        validate_compatibility_generations(&configuration).unwrap();
        configuration
            .peer_projection_catalog
            .push(RuntimePeerProjection {
                projection_id: Uuid::from_u128(4097),
                ..template
            });
        assert!(validate_compatibility_generations(&configuration).is_err());
    }

    /// Bridge the real Cloud database publisher and local Core signer to the
    /// Runtime verifier. This gate verifies configuration and signatures; it
    /// deliberately does not claim to exercise a live TUN or QUIC data path.
    #[test]
    #[ignore = "requires the Cloud database signed-policy fixture and local Core binary"]
    fn cloud_database_core_runtime_signed_policy_bridge() {
        let fixture = PathBuf::from(
            std::env::var_os("CANDY_POLICY_FIXTURE_OUTPUT_DIR")
                .expect("set CANDY_POLICY_FIXTURE_OUTPUT_DIR"),
        );
        let core = PathBuf::from(
            std::env::var_os("CANDY_POLICY_FIXTURE_CORE_PATH")
                .expect("set CANDY_POLICY_FIXTURE_CORE_PATH"),
        );
        let configuration: RuntimeConfiguration =
            serde_json::from_slice(&fs::read(fixture.join("runtime-configuration.json")).unwrap())
                .unwrap();
        let fields: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.join("identity.json")).unwrap()).unwrap();
        let field = |name: &str| Uuid::parse_str(fields[name].as_str().unwrap()).unwrap();
        let mut identity = identity();
        identity.tenant_id = Some(field("tenant_id"));
        identity.site_id = Some(field("site_id"));
        identity.device_id = field("device_id");
        identity.device_key_id = field("device_key_id");
        validate_configuration(&configuration, &identity).unwrap();
        assert_eq!(configuration.compatibility_generations.len(), 2);
        assert!(
            configuration.compatibility_generations[0].segment_generation
                < configuration.compatibility_generations[1].segment_generation
        );
        let segment = decode_envelope(&configuration.segment_snapshot, "bridge segment").unwrap();
        let projection =
            decode_envelope(&configuration.site_projection, "bridge projection").unwrap();
        let state = tempfile::tempdir().unwrap();
        verify_control_with_core(
            state.path(),
            Some(&core),
            &configuration,
            &identity,
            &segment,
            &projection,
            None,
        )
        .unwrap();
        let compatibility =
            decode_compatibility_generations(&configuration.compatibility_generations).unwrap();
        verify_compatibility_with_core(
            state.path(),
            Some(&core),
            &configuration,
            &identity,
            &compatibility,
            None,
        )
        .unwrap();

        let mut tampered = projection;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(verify_control_with_core(
            state.path(),
            Some(&core),
            &configuration,
            &identity,
            &segment,
            &tampered,
            None
        )
        .is_err());
    }

    #[test]
    fn compatibility_report_rejects_mixed_generation_hash_and_device_identity() {
        let identity = identity();
        let mut configuration = configuration();
        configuration.compatibility_generations = vec![compatibility_generation()];
        let generation = &configuration.compatibility_generations[0];
        let projection = &generation.peer_projection_catalog[0];
        let mut report = compatibility_report(&configuration, generation);
        validate_compatibility_report(&report, &configuration, generation, projection, &identity)
            .unwrap();

        report.segment_generation = configuration.segment_generation;
        assert!(validate_compatibility_report(
            &report,
            &configuration,
            generation,
            projection,
            &identity,
        )
        .is_err());
        report = compatibility_report(&configuration, generation);
        report.segment_content_hash = Some("77".repeat(32));
        assert!(validate_compatibility_report(
            &report,
            &configuration,
            generation,
            projection,
            &identity,
        )
        .is_err());
        report = compatibility_report(&configuration, generation);
        report.device_key_id = identity.device_key_id.simple().to_string();
        assert!(validate_compatibility_report(
            &report,
            &configuration,
            generation,
            projection,
            &identity,
        )
        .is_err());
        report = compatibility_report(&configuration, generation);
        report.projection_stale_until = Some(unix_now().unwrap().saturating_sub(1));
        assert!(validate_compatibility_report(
            &report,
            &configuration,
            generation,
            projection,
            &identity,
        )
        .is_err());
    }

    #[test]
    fn core_report_must_bind_every_runtime_identity_dimension() {
        let identity = identity();
        let configuration = configuration();
        let mut report = VerifiedControlReport {
            schema_version: 1,
            ok: true,
            tenant_id: identity.tenant_id.unwrap().simple().to_string(),
            segment_id: configuration.segment_id.simple().to_string(),
            site_id: identity.site_id.unwrap().simple().to_string(),
            attachment_id: configuration.attachment_id.simple().to_string(),
            projection_id: configuration.projection_id.simple().to_string(),
            device_id: identity.device_id.simple().to_string(),
            device_key_id: identity.device_key_id.simple().to_string(),
            segment_generation: configuration.segment_generation,
            segment_content_hash: None,
            segment_not_before: None,
            segment_stale_until: None,
            projection_generation: configuration.projection_generation,
            projection_content_hash: configuration.projection_content_hash.clone(),
            projection_not_before: None,
            projection_stale_until: None,
        };
        validate_verified_report(&report, &configuration, &identity).unwrap();
        report.device_id = Uuid::new_v4().simple().to_string();
        assert!(validate_verified_report(&report, &configuration, &identity).is_err());
    }

    #[test]
    fn atomic_state_rejects_symlink_parent_and_replaces_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        atomic_bytes(&path, b"first", 0o600).unwrap();
        atomic_bytes(&path, b"second", 0o600).unwrap();
        assert_eq!(fs::read(path).unwrap(), b"second");
    }

    #[test]
    fn prepared_configuration_does_not_replace_the_active_pointer() {
        let directory = tempfile::tempdir().unwrap();
        publish_configuration_generation(
            directory.path(),
            &format!("{:x}", Sha256::digest(b"prepared-generation")),
            b"prepared-segment",
            b"prepared-projection",
            &[],
            &[],
            &[],
            &[],
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            br#"{"generation":1,"activation_phase":"prepare"}"#,
            br#"{"schema_version":1}"#,
            false,
        )
        .unwrap();

        assert!(!directory.path().join("configuration").exists());
        assert_eq!(
            fs::read_dir(directory.path().join("generations"))
                .unwrap()
                .count(),
            1
        );
    }

    #[test]
    fn configuration_generation_switch_is_atomic_and_immutable() {
        let directory = tempfile::tempdir().unwrap();
        publish_configuration_generation(
            directory.path(),
            &format!("{:x}", Sha256::digest(b"generation-1")),
            b"segment-1",
            b"projection-1",
            &[],
            &[],
            &[],
            &[],
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            br#"{"generation":1}"#,
            br#"{"schema_version":1}"#,
            true,
        )
        .unwrap();
        let current = directory.path().join("configuration");
        assert!(fs::symlink_metadata(&current)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            fs::read(current.join("segment.snapshot")).unwrap(),
            b"segment-1"
        );

        publish_configuration_generation(
            directory.path(),
            &format!("{:x}", Sha256::digest(b"generation-2")),
            b"segment-2",
            b"projection-2",
            &[],
            &[],
            &[],
            &[],
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            br#"{"generation":2}"#,
            br#"{"schema_version":1}"#,
            true,
        )
        .unwrap();
        assert_eq!(
            fs::read(current.join("segment.snapshot")).unwrap(),
            b"segment-2"
        );
        assert_eq!(
            fs::read_dir(directory.path().join("generations"))
                .unwrap()
                .count(),
            2
        );
    }

    #[test]
    fn compatibility_generation_is_published_in_an_independent_read_only_directory() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let catalog = compatibility_generation();
        let decoded = decode_compatibility_generations(std::slice::from_ref(&catalog)).unwrap();
        let paths = write_compatibility_directories(
            directory.path(),
            std::slice::from_ref(&catalog),
            &decoded,
            0o400,
            0o500,
        )
        .unwrap();
        verify_compatibility_directories(
            directory.path(),
            std::slice::from_ref(&catalog),
            &decoded,
        )
        .unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(
            fs::metadata(&paths[0].segment_snapshot)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        assert!(paths[0]
            .segment_snapshot
            .starts_with(directory.path().join("compatibility-generations")));

        make_compatibility_directories_writable(directory.path(), std::slice::from_ref(&catalog))
            .unwrap();
        assert_eq!(
            fs::metadata(paths[0].segment_snapshot.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn cloud_underlay_requires_at_least_one_ipv4_address() {
        assert_eq!(
            cloud_ipv4_exclusions(&["127.0.0.1:443".parse().unwrap()]).unwrap(),
            vec!["127.0.0.1/32"]
        );
        assert!(cloud_ipv4_exclusions(&["[::1]:443".parse().unwrap()]).is_err());
    }

    #[test]
    fn cloud_endpoint_cache_breaks_the_full_tunnel_dns_dependency() {
        let directory = tempfile::tempdir().unwrap();
        let cloud = Url::parse("https://cloud.example.invalid").unwrap();
        let cached = "198.51.100.27:443".parse().unwrap();
        atomic_json(
            &directory.path().join(CLOUD_ENDPOINT_CACHE),
            &CloudEndpointCache {
                schema_version: 1,
                host: "cloud.example.invalid".into(),
                port: 443,
                addresses: vec![cached],
                updated_at_unix: 1,
            },
            0o600,
        )
        .unwrap();

        assert_eq!(
            resolve_cloud_endpoints_with(directory.path(), &cloud, |_, _| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "DNS unavailable",
                ))
            })
            .unwrap(),
            vec![cached]
        );

        let wrong_cloud = Url::parse("https://other.example.invalid").unwrap();
        assert!(
            resolve_cloud_endpoints_with(directory.path(), &wrong_cloud, |_, _| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "DNS unavailable",
                ))
            })
            .is_err()
        );

        let fresh = "203.0.113.19:443".parse().unwrap();
        assert_eq!(
            resolve_cloud_endpoints_with(directory.path(), &cloud, |host, port| {
                assert_eq!((host, port), ("cloud.example.invalid", 443));
                Ok(vec![fresh])
            })
            .unwrap(),
            vec![fresh]
        );
        let cache = read_bounded_json(
            &directory.path().join(CLOUD_ENDPOINT_CACHE),
            MAX_PROFILE_BYTES,
        )
        .unwrap();
        assert_eq!(
            validate_cached_cloud_endpoints(cache, "cloud.example.invalid", 443).unwrap(),
            vec![fresh]
        );
    }

    #[test]
    fn activation_digest_changes_when_grant_material_changes() {
        let manifest = |grant_id: u8, digest: &str| ActivationGrantManifest {
            node_pool_id: Uuid::from_bytes([1; 16]),
            grant_id: Uuid::from_bytes([grant_id; 16]),
            grant_sha256: digest.to_owned(),
            refresh_after_unix: 100,
            expires_at_unix: 200,
        };
        let delivery = "11".repeat(32);
        let first = activation_digest(&delivery, &[(manifest(2, "aa"), vec![1, 2, 3])]).unwrap();
        let second = activation_digest(&delivery, &[(manifest(3, "bb"), vec![1, 2, 4])]).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn withdrawal_requests_route_cleanup_before_revoking_active_proof() {
        let directory = tempfile::tempdir().unwrap();
        let activations = directory.path().join("activations");
        fs::create_dir(&activations).unwrap();
        let id = "a".repeat(64);
        fs::create_dir(activations.join(&id)).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                Path::new("activations").join(&id),
                directory.path().join("candidate"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                Path::new("activations").join(&id),
                directory.path().join("active"),
            )
            .unwrap();
        }
        request_local_activation_withdrawal(directory.path()).unwrap();
        assert!(!directory.path().join("candidate").exists());
        assert!(directory.path().join("active").exists());
        let request: serde_json::Value = serde_json::from_slice(
            &fs::read(directory.path().join("withdrawal-request-v1.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(request["reason"], "cloud_configuration_withdrawn");
        assert_eq!(request["active_target"], format!("activations/{id}"));
    }

    #[test]
    fn completed_withdrawal_does_not_recreate_a_cleanup_request() {
        let directory = tempfile::tempdir().unwrap();
        request_local_activation_withdrawal(directory.path()).unwrap();
        assert!(!directory.path().join("withdrawal-request-v1.json").exists());
    }

    #[test]
    fn broad_runtime_state_root_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_private_state_root(directory.path()).is_err());
    }

    fn activation_outcome_fixture(
        state: &str,
        error_code: Option<&str>,
        generation: u64,
    ) -> (tempfile::TempDir, String) {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let activation_id = "a".repeat(64);
        let delivery = "b".repeat(64);
        let activations = directory.path().join("activations");
        fs::create_dir(&activations).unwrap();
        fs::set_permissions(&activations, fs::Permissions::from_mode(0o700)).unwrap();
        let activation = activations.join(&activation_id);
        fs::create_dir(&activation).unwrap();
        fs::set_permissions(&activation, fs::Permissions::from_mode(0o700)).unwrap();
        atomic_json(
            &activation.join("activation-v1.json"),
            &ActivationDescriptor {
                schema_version: 1,
                activation_id: activation_id.clone(),
                delivery_etag: format!("\"sha256-{delivery}\""),
                delivery_sha256: delivery,
                projection_publication_id: Uuid::from_bytes([8; 16]),
                projection_content_hash: "c".repeat(64),
                segment_generation: 3,
                projection_generation: 7,
                core_role: "client_sdwan".into(),
                core_config: "core.toml".into(),
                netd_declaration: "declaration.json".into(),
                grant_refresh_after_unix: 0,
                grant_expires_at_unix: 0,
            },
            0o600,
        )
        .unwrap();
        symlink(
            Path::new("activations").join(&activation_id),
            directory.path().join("candidate"),
        )
        .unwrap();
        let status_path = directory.path().join("core.status.json");
        let token = "receipt-fixture-process-token";
        atomic_json(
            &status_path,
            &serde_json::json!({
                "schema_version": 3, "pid": std::process::id(), "generation": generation,
                "policy_generation": generation, "readiness_token": token, "lifecycle": "active"
            }),
            0o600,
        )
        .unwrap();
        #[cfg(target_os = "linux")]
        let process_start_ticks = fs::read_to_string(format!("/proc/{}/stat", std::process::id()))
            .unwrap()
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(19)
            .unwrap()
            .parse::<u64>()
            .unwrap();
        #[cfg(not(target_os = "linux"))]
        let process_start_ticks = serde_json::Value::Null;
        atomic_json(
            &directory.path().join("activation-ready-v1.json"),
            &serde_json::json!({
                "schema_version": 2,
                "activation_id": activation_id,
                "candidate_target": format!("activations/{activation_id}"),
                "generation": generation,
                "agent_pid": if state == "committed" { std::process::id() } else { u32::MAX },
                "state": state,
                "error_code": error_code,
                "core_proof": { "pid": std::process::id(), "status_path": status_path, "readiness_token_sha256": format!("{:x}", Sha256::digest(token.as_bytes())), "process_start_ticks": process_start_ticks },
            }),
            0o600,
        )
        .unwrap();
        (directory, activation_id)
    }

    #[test]
    fn committed_receipt_is_bound_to_candidate_before_atomic_promotion() {
        let (directory, activation_id) = activation_outcome_fixture("committed", None, 7);
        let outcome = read_activation_ready_receipt(directory.path())
            .unwrap()
            .unwrap();
        promote_committed_activation(directory.path(), &outcome).unwrap();
        assert_eq!(
            fs::read_link(directory.path().join("active")).unwrap(),
            Path::new("activations").join(&activation_id)
        );
        let proof: ActiveActivationProof = read_bounded_json(
            &directory.path().join("active-activation-v1.json"),
            MAX_PROFILE_BYTES,
        )
        .unwrap();
        assert_eq!(proof.activation_id, activation_id);
        assert_eq!(proof.projection_generation, 7);
        assert_eq!(proof.state, "committed");
    }

    #[test]
    fn partial_peer_loss_does_not_reject_or_block_a_committed_policy_receipt() {
        let (directory, activation_id) = activation_outcome_fixture("committed", None, 7);
        let status_path = directory.path().join("core.status.json");
        let mut status: serde_json::Value =
            read_bounded_json(&status_path, MAX_PROFILE_BYTES).unwrap();
        status["configured_peers"] = 2.into();
        status["active_peers"] = 1.into();
        status["required_route_owners"] = 2.into();
        status["ready_route_owners"] = 1.into();
        status["fail_open_required"] = true.into();
        status["failed_prefixes"] = serde_json::json!(["10.30.0.0/16"]);
        status["last_error_code"] = "route_has_no_active_peer".into();
        atomic_json(&status_path, &status, 0o600).unwrap();
        let outcome = read_activation_ready_receipt(directory.path())
            .unwrap()
            .unwrap();
        promote_committed_activation(directory.path(), &outcome).unwrap();
        assert_eq!(
            fs::read_link(directory.path().join("active")).unwrap(),
            Path::new("activations").join(activation_id)
        );
        let proof: ActiveActivationProof = read_bounded_json(
            &directory.path().join("active-activation-v1.json"),
            MAX_PROFILE_BYTES,
        )
        .unwrap();
        assert_eq!(proof.state, "committed");
        assert_eq!(proof.projection_generation, 7);
    }

    #[test]
    fn committed_receipt_requires_current_core_process_status_proof() {
        for corruption in [
            "legacy",
            "token",
            "generation",
            "pid",
            "lifecycle",
            "permissions",
        ] {
            let (directory, _) = activation_outcome_fixture("committed", None, 7);
            let receipt_path = directory.path().join("activation-ready-v1.json");
            let status_path = directory.path().join("core.status.json");
            let mut receipt: serde_json::Value =
                read_bounded_json(&receipt_path, MAX_PROFILE_BYTES).unwrap();
            let mut status: serde_json::Value =
                read_bounded_json(&status_path, MAX_PROFILE_BYTES).unwrap();
            match corruption {
                "legacy" => {
                    receipt["schema_version"] = 1.into();
                    receipt.as_object_mut().unwrap().remove("core_proof");
                }
                "token" => status["readiness_token"] = "another-process-token".into(),
                "generation" => status["policy_generation"] = 6.into(),
                "pid" => status["pid"] = 0.into(),
                "lifecycle" => status["lifecycle"] = "stopped".into(),
                "permissions" => (),
                _ => unreachable!(),
            }
            atomic_json(&receipt_path, &receipt, 0o600).unwrap();
            atomic_json(
                &status_path,
                &status,
                if corruption == "permissions" {
                    0o644
                } else {
                    0o600
                },
            )
            .unwrap();
            assert!(
                read_activation_ready_receipt(directory.path())
                    .unwrap()
                    .is_none(),
                "{corruption}"
            );
            assert!(!directory.path().join("active").exists());
            assert!(directory.path().join("candidate").exists());
        }
    }

    #[test]
    fn committed_receipt_for_exited_core_is_ignored_with_live_agent() {
        let (directory, _) = activation_outcome_fixture("committed", None, 7);
        let mut core = std::process::Command::new("sh")
            .arg("-c")
            .arg("exec sleep 30")
            .spawn()
            .unwrap();
        let core_pid = core.id();
        let receipt_path = directory.path().join("activation-ready-v1.json");
        let mut receipt: serde_json::Value =
            read_bounded_json(&receipt_path, MAX_PROFILE_BYTES).unwrap();
        receipt["core_proof"]["pid"] = core_pid.into();
        #[cfg(target_os = "linux")]
        {
            let stat = fs::read_to_string(format!("/proc/{core_pid}/stat")).unwrap();
            let start = stat
                .rsplit_once(')')
                .unwrap()
                .1
                .split_whitespace()
                .nth(19)
                .unwrap()
                .parse::<u64>()
                .unwrap();
            receipt["core_proof"]["process_start_ticks"] = start.into();
        }
        let status_path = directory.path().join("core.status.json");
        let mut status: serde_json::Value =
            read_bounded_json(&status_path, MAX_PROFILE_BYTES).unwrap();
        status["pid"] = core_pid.into();
        atomic_json(&status_path, &status, 0o600).unwrap();
        atomic_json(&receipt_path, &receipt, 0o600).unwrap();
        assert!(read_activation_ready_receipt(directory.path())
            .unwrap()
            .is_some());
        core.kill().unwrap();
        core.wait().unwrap();
        assert!(read_activation_ready_receipt(directory.path())
            .unwrap()
            .is_none());
    }

    #[test]
    fn committed_receipt_with_expired_grant_cannot_promote_candidate() {
        let (directory, activation_id) = activation_outcome_fixture("committed", None, 7);
        let descriptor_path = directory
            .path()
            .join("activations")
            .join(activation_id)
            .join("activation-v1.json");
        let mut descriptor: ActivationDescriptor =
            read_bounded_json(&descriptor_path, MAX_PROFILE_BYTES).unwrap();
        descriptor.grant_refresh_after_unix = 1;
        descriptor.grant_expires_at_unix = 2;
        atomic_json(&descriptor_path, &descriptor, 0o600).unwrap();
        assert!(read_activation_ready_receipt(directory.path())
            .unwrap()
            .is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receipt_process_start_epoch_prevents_pid_reuse() {
        let (directory, _) = activation_outcome_fixture("committed", None, 7);
        let receipt_path = directory.path().join("activation-ready-v1.json");
        let mut receipt: serde_json::Value =
            read_bounded_json(&receipt_path, MAX_PROFILE_BYTES).unwrap();
        receipt["core_proof"]["process_start_ticks"] = 0.into();
        atomic_json(&receipt_path, &receipt, 0o600).unwrap();
        assert!(read_activation_ready_receipt(directory.path())
            .unwrap()
            .is_none());
    }

    #[test]
    fn committed_receipt_refreshes_stale_proof_for_same_active_candidate() {
        use std::os::unix::fs::symlink;

        let (directory, activation_id) = activation_outcome_fixture("committed", None, 7);
        let target = Path::new("activations").join(&activation_id);
        symlink(&target, directory.path().join("active")).unwrap();
        atomic_json(
            &directory.path().join("active-activation-v1.json"),
            &serde_json::json!({
                "schema_version": 1,
                "activation_id": activation_id,
                "candidate_target": target,
                "projection_generation": 7,
                "delivery_etag": format!("\"sha256-{}\"", "b".repeat(64)),
                "agent_pid": u32::MAX,
                "state": "committed",
                "committed_at_unix": 1
            }),
            0o600,
        )
        .unwrap();

        let outcome = read_activation_ready_receipt(directory.path())
            .unwrap()
            .unwrap();
        promote_committed_activation(directory.path(), &outcome).unwrap();

        let proof: ActiveActivationProof = read_bounded_json(
            &directory.path().join("active-activation-v1.json"),
            MAX_PROFILE_BYTES,
        )
        .unwrap();
        assert_eq!(proof.activation_id, activation_id);
        assert_eq!(proof.agent_pid, std::process::id());
        assert_eq!(
            fs::read_link(directory.path().join("active")).unwrap(),
            target
        );
    }

    #[test]
    fn rejected_receipt_removes_only_candidate_and_preserves_last_good_active() {
        use std::os::unix::fs::symlink;
        let (directory, _) =
            activation_outcome_fixture("rejected", Some("core_readiness_failed"), 7);
        let last_good = Path::new("activations").join("d".repeat(64));
        symlink(&last_good, directory.path().join("active")).unwrap();
        let outcome = read_activation_ready_receipt(directory.path())
            .unwrap()
            .unwrap();
        remove_candidate_if_matches(directory.path(), &outcome).unwrap();
        assert!(!directory.path().join("candidate").exists());
        assert_eq!(
            fs::read_link(directory.path().join("active")).unwrap(),
            last_good
        );
    }

    #[test]
    fn rejected_receipt_for_active_target_preserves_last_good_evidence() {
        use std::os::unix::fs::symlink;

        let (directory, activation_id) =
            activation_outcome_fixture("rejected", Some("core_readiness_failed"), 7);
        let target = Path::new("activations").join(&activation_id);
        symlink(&target, directory.path().join("active")).unwrap();
        atomic_json(
            &directory.path().join("active-activation-v1.json"),
            &serde_json::json!({
                "schema_version": 1,
                "activation_id": activation_id,
                "candidate_target": target,
                "projection_generation": 7,
                "delivery_etag": format!("\"sha256-{}\"", "b".repeat(64)),
                "agent_pid": std::process::id(),
                "state": "committed",
                "committed_at_unix": 1_787_350_000_u64
            }),
            0o600,
        )
        .unwrap();
        let outcome = read_activation_ready_receipt(directory.path())
            .unwrap()
            .unwrap();
        remove_candidate_if_matches(directory.path(), &outcome).unwrap();

        assert_eq!(
            fs::read_link(directory.path().join("active")).unwrap(),
            target
        );
        assert!(directory.path().join("active-activation-v1.json").is_file());
        assert!(!directory.path().join("candidate").exists());
    }

    #[test]
    fn receipt_generation_must_match_immutable_candidate() {
        let (directory, _) = activation_outcome_fixture("committed", None, 8);
        assert!(read_activation_ready_receipt(directory.path()).is_err());
    }

    #[test]
    fn stale_receipt_is_discarded_after_candidate_withdrawal_or_replacement() {
        use std::os::unix::fs::symlink;
        let (directory, _) = activation_outcome_fixture("committed", None, 7);
        fs::remove_file(directory.path().join("candidate")).unwrap();
        assert!(read_activation_ready_receipt(directory.path())
            .unwrap()
            .is_none());
        assert!(!directory.path().join("activation-ready-v1.json").exists());

        let (directory, _) = activation_outcome_fixture("rejected", Some("core_exit"), 7);
        fs::remove_file(directory.path().join("candidate")).unwrap();
        symlink(
            Path::new("activations").join("d".repeat(64)),
            directory.path().join("candidate"),
        )
        .unwrap();
        assert!(read_activation_ready_receipt(directory.path())
            .unwrap()
            .is_none());
        assert!(!directory.path().join("activation-ready-v1.json").exists());
    }

    #[test]
    fn legacy_sync_state_defaults_to_no_activation_requirement() {
        let state: SyncState =
            serde_json::from_str(r#"{"schema_version":1,"etag":null,"configuration_sha256":null}"#)
                .unwrap();
        assert!(!state.activation_required);
        assert!(state.activation_rejected_etag.is_none());
    }

    #[test]
    fn core_control_uses_fixed_width_hex_scopes() {
        let directory = tempfile::tempdir().unwrap();
        let mut configuration = configuration();
        configuration.grant_verification_keys = vec![RuntimeGrantVerificationKey {
            key_id: "grant-key".into(),
            ed25519_public_key: "11".repeat(32),
            issuer_id: Uuid::parse_str("31b6bd7f-4fd7-42f9-842c-9e0d635c9ea9").unwrap(),
            environment_id: Uuid::parse_str("d12c8a2f-18d2-44ba-810c-7d5b5097058f").unwrap(),
        }];
        let rendered = render_core_control_config(directory.path(), &configuration, &[]).unwrap();
        assert!(rendered.contains("issuer_id = \"31b6bd7f4fd742f9842c9e0d635c9ea9\""));
        assert!(rendered.contains("environment_id = \"d12c8a2f18d244ba810c7d5b5097058f\""));
        assert!(!rendered.contains("31b6bd7f-4fd7-42f9-842c-9e0d635c9ea9"));
    }

    #[test]
    fn rendered_transport_translates_protocol_presets_to_core_toml() {
        let mut candidate = DiscoveredCandidate {
            candidate_id: "13".repeat(16),
            peer_site_id: "14".repeat(16),
            peer_attachment_id: "12".repeat(16),
            kind: "direct".into(),
            priority: 1,
            endpoint: "198.51.100.2:443".into(),
            node_pool_id: "15".repeat(16),
            transport_node_id: "16".repeat(16),
            transport_node_key_id: "17".repeat(16),
            server_name: "peer.example".into(),
            server_cert_sha256: "18".repeat(32),
            transport_preset: "current".into(),
            authorization: CorePolicyRef {
                policy_id: "09".repeat(16),
                generation: 5,
                content_hash: "11".repeat(32),
            },
        };
        for (wire, core) in [
            ("current", "current"),
            ("bbr_v1", "bbr-v1"),
            ("aggressive", "aggressive"),
        ] {
            candidate.transport_preset = wire.into();
            let rendered = render_transport_config(
                &candidate,
                &identity(),
                Path::new("/secure/grant"),
                Path::new("/secure/signing-key"),
            )
            .unwrap();
            let document = rendered.parse::<toml_edit::DocumentMut>().unwrap();
            assert_eq!(
                document["transport"]["candy_bbr_preset"].as_str(),
                Some(core)
            );
            assert_eq!(
                document["transport"]["congestion"].as_str(),
                Some("candy-bbr")
            );
        }
        candidate.transport_preset = "unknown".into();
        assert!(render_transport_config(
            &candidate,
            &identity(),
            Path::new("/secure/grant"),
            Path::new("/secure/key"),
        )
        .is_err());
    }

    #[test]
    fn server_activation_is_driven_by_either_inbound_or_outbound_candidates() {
        let mut configuration = configuration();
        let mut discovery = discovery();
        assert!(!activation_required(true, &configuration, &discovery));
        discovery.outbound_candidates.push(DiscoveredCandidate {
            candidate_id: "13".repeat(16),
            peer_site_id: "14".repeat(16),
            peer_attachment_id: "12".repeat(16),
            kind: "direct".into(),
            priority: 1,
            endpoint: "198.51.100.2:443".into(),
            node_pool_id: "15".repeat(16),
            transport_node_id: "16".repeat(16),
            transport_node_key_id: "17".repeat(16),
            server_name: "peer.example".into(),
            server_cert_sha256: "18".repeat(32),
            transport_preset: "current".into(),
            authorization: CorePolicyRef {
                policy_id: "09".repeat(16),
                generation: 5,
                content_hash: "11".repeat(32),
            },
        });
        assert!(activation_required(true, &configuration, &discovery));
        assert!(activation_required(false, &configuration, &discovery));
        discovery.outbound_candidates.clear();
        configuration.peer_projection_catalog = vec![RuntimePeerProjection {
            projection_id: Uuid::from_bytes([10; 16]),
            projection_generation: 5,
            projection_content_hash: "33".repeat(32),
            site_projection: URL_SAFE_NO_PAD.encode(b"peer"),
        }];
        assert!(activation_required(true, &configuration, &discovery));
        assert!(!activation_required(false, &configuration, &discovery));
    }

    #[test]
    fn client_activation_carries_signed_inbound_catalog_and_retained_references() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = configuration();
        config.grant_verification_keys = vec![RuntimeGrantVerificationKey {
            key_id: "grant-key".into(),
            ed25519_public_key: "44".repeat(32),
            issuer_id: Uuid::from_bytes([11; 16]),
            environment_id: Uuid::from_bytes([12; 16]),
        }];
        config.peer_projection_catalog = vec![RuntimePeerProjection {
            projection_id: Uuid::from_bytes([10; 16]),
            projection_generation: 5,
            projection_content_hash: "33".repeat(32),
            site_projection: URL_SAFE_NO_PAD.encode(b"signed-peer"),
        }];
        config.compatibility_generations = vec![compatibility_generation()];
        let rendered = render_client_activation_control(
            directory.path(),
            Path::new("/immutable/activation"),
            &config,
            &[],
        )
        .unwrap();
        let control: toml_edit::DocumentMut = rendered.parse().unwrap();
        assert_eq!(
            control["inbound_server_config"].as_str(),
            Some("/immutable/activation/inbound.toml")
        );
        let inbound: toml_edit::DocumentMut =
            fs::read_to_string(directory.path().join("inbound.toml"))
                .unwrap()
                .parse()
                .unwrap();
        assert_eq!(inbound["sdwan"]["peer_projections"][0].as_str(), Some("/immutable/activation/peer-projections/0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a-5.projection"));
        assert!(
            inbound["sdwan"]["compatibility_generations"][0]["segment_snapshot"]
                .as_str()
                .unwrap()
                .starts_with("/immutable/activation/compatibility-generations/")
        );
        assert_eq!(
            inbound["cloud_auth"]["verification_keys"][0]["key_id"].as_str(),
            Some("grant-key")
        );
    }

    #[test]
    fn server_config_merge_removes_psk_users_and_adds_scoped_cloud_auth() {
        let directory = tempfile::tempdir().unwrap();
        let ordinary = directory.path().join("server.toml");
        fs::write(
            &ordinary,
            "listen = \"0.0.0.0:18444\"\ndevelopment_ephemeral_certificate = true\n\n[[users]]\nkey_id = \"ordinary-user\"\nsecret = \"ordinary-secret\"\n",
        )
        .unwrap();
        let mut configuration = configuration();
        configuration.grant_verification_keys = vec![RuntimeGrantVerificationKey {
            key_id: "cloud-key-1".into(),
            ed25519_public_key: "44".repeat(32),
            issuer_id: Uuid::from_bytes([11; 16]),
            environment_id: Uuid::from_bytes([12; 16]),
        }];
        let rendered = render_server_activation_config(
            &ordinary,
            None,
            &configuration,
            Path::new("/secure/segment.snapshot"),
            Path::new("/secure/local.projection"),
            &[PathBuf::from("/secure/peer.projection")],
            &[ServerCompatibilityGenerationPaths {
                segment_generation: 3,
                segment_snapshot: PathBuf::from("/secure/compatibility/segment.snapshot"),
                peer_projections: vec![PathBuf::from("/secure/compatibility/peer.projection")],
            }],
            &[ServerOutboundPeerActivation {
                candidate_id: "13".repeat(16),
                tunnel_id: 42,
                transport_config: PathBuf::from("/secure/transport.toml"),
            }],
        )
        .unwrap();
        let document = rendered.parse::<toml_edit::DocumentMut>().unwrap();
        assert_eq!(document["listen"].as_str(), Some("0.0.0.0:18444"));
        assert!(!document.as_table().contains_key("users"));
        assert!(!rendered.contains("ordinary-secret"));
        assert_eq!(document["cloud_auth"]["enabled"].as_bool(), Some(true));
        assert_eq!(
            document["cloud_auth"]["verification_keys"][0]["key_id"].as_str(),
            Some("cloud-key-1")
        );
        assert_eq!(document["sdwan"]["enabled"].as_bool(), Some(true));
        assert_eq!(
            document["sdwan"]["peer_projections"][0].as_str(),
            Some("/secure/peer.projection")
        );
        assert_eq!(
            document["sdwan"]["compatibility_generations"][0]["segment_generation"].as_integer(),
            Some(3)
        );
        assert_eq!(
            document["sdwan"]["compatibility_generations"][0]["peer_projections"][0].as_str(),
            Some("/secure/compatibility/peer.projection")
        );
        assert_eq!(
            document["sdwan"]["outbound_peers"][0]["candidate_id"].as_str(),
            Some("13131313131313131313131313131313")
        );
        assert_eq!(
            document["sdwan"]["outbound_peers"][0]["tunnel_id"].as_integer(),
            Some(42)
        );
    }

    #[test]
    fn server_config_merge_rejects_preexisting_managed_sections() {
        let directory = tempfile::tempdir().unwrap();
        let ordinary = directory.path().join("server.toml");
        fs::write(
            &ordinary,
            "listen = \"127.0.0.1:8443\"\n[cloud_auth]\nenabled = false\n",
        )
        .unwrap();
        assert!(render_server_activation_config(
            &ordinary,
            None,
            &configuration(),
            Path::new("segment"),
            Path::new("local"),
            &[PathBuf::from("peer")],
            &[],
            &[],
        )
        .is_err());
    }

    #[test]
    fn linux_default_state_directory_is_canonical() {
        let args = Args::try_parse_from(["candy-cloud-sync", "sync-once"]).unwrap();
        assert_eq!(args.state_dir, PathBuf::from("/var/lib/candy/sdwan"));
    }
}
