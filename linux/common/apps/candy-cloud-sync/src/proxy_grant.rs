use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyGrantSubject {
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub device_key_id: Uuid,
    pub node_pool_id: Uuid,
}
impl ProxyGrantSubject {
    fn hash(&self, domain: &[u8], sequence: Option<u64>) -> Result<String> {
        ensure!(
            [
                self.tenant_id,
                self.device_id,
                self.device_key_id,
                self.node_pool_id
            ]
            .iter()
            .all(|id| !id.is_nil()),
            "proxy Grant subject contains a nil identifier"
        );
        let mut digest = Sha256::new();
        digest.update(domain);
        for id in [
            self.tenant_id,
            self.device_id,
            self.device_key_id,
            self.node_pool_id,
        ] {
            digest.update(id.as_bytes());
        }
        if let Some(sequence) = sequence {
            digest.update(sequence.to_be_bytes());
        }
        Ok(format!("{:x}", digest.finalize()))
    }
    pub fn request_id(&self, sequence: u64) -> Result<String> {
        ensure!(sequence != 0, "proxy Grant sequence must be nonzero");
        Ok(format!(
            "proxy-v1-{}",
            self.hash(b"candy/proxy-grant-request-v1\0", Some(sequence))?
        ))
    }
    pub fn cache_id(&self) -> Result<String> {
        self.hash(b"candy/proxy-grant-state-v1\0", None)
    }
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyGrantIssueRequest {
    request_id: String,
    node_pool_id: Uuid,
    service_class: &'static str,
    service_permission: &'static str,
}
impl ProxyGrantIssueRequest {
    pub fn new(subject: &ProxyGrantSubject, sequence: u64) -> Result<Self> {
        Ok(Self {
            request_id: subject.request_id(sequence)?,
            node_pool_id: subject.node_pool_id,
            service_class: "private",
            service_permission: "private.connect",
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyGrantTrust {
    pub key_id: String,
    pub public_key: String,
    pub issuer_id: Uuid,
    pub environment_id: Uuid,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedProxyGrantReport {
    pub schema_version: u16,
    pub ok: bool,
    pub grant_id: Uuid,
    pub envelope_sha256: String,
    pub signing_key_id: String,
    pub issuer_id: Uuid,
    pub environment_id: Uuid,
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub device_key_id: Uuid,
    pub device_public_key: String,
    pub node_pool_id: Uuid,
    pub service_class: String,
    pub service_permission: String,
    pub service_permissions: u64,
    pub route_policy_present: bool,
    pub dns_policy_present: bool,
    pub not_before_unix: u64,
    pub issued_at_unix: u64,
    pub refresh_after_unix: u64,
    pub expires_at_unix: u64,
    pub policy_generation: u64,
    pub entitlement_generation: u64,
}

pub fn verify_proxy_grant_via_core(
    core: &Path,
    grant: &Path,
    trust: &ProxyGrantTrust,
    subject: &ProxyGrantSubject,
    device_public_key: &str,
) -> Result<VerifiedProxyGrantReport> {
    subject.cache_id()?;
    ensure!(
        canonical_hex(&trust.public_key, 32)
            && canonical_hex(device_public_key, 32)
            && !trust.key_id.is_empty()
            && trust.key_id.len() <= 64
            && trust.key_id.is_ascii()
            && !trust.issuer_id.is_nil()
            && !trust.environment_id.is_nil(),
        "proxy Grant trust is invalid"
    );
    let raw = read_envelope(grant)?;
    let output = super::command_probe::output_controlled(
        Command::new(core)
            .args(["client", "proxy", "verify-grant", "--grant"])
            .arg(grant)
            .args(["--public-key", &trust.public_key])
            .args(["--key-id", &trust.key_id])
            .args(["--issuer-id", &trust.issuer_id.to_string()])
            .args(["--environment-id", &trust.environment_id.to_string()])
            .args(["--tenant-id", &subject.tenant_id.to_string()])
            .args(["--device-id", &subject.device_id.to_string()])
            .args(["--device-key-id", &subject.device_key_id.to_string()])
            .args(["--device-public-key", device_public_key])
            .args(["--node-pool-id", &subject.node_pool_id.to_string()]),
        64 * 1024,
        Duration::from_secs(5),
        None,
    )
    .context("run bounded Core proxy Grant verifier")?;
    ensure!(
        output.status.success(),
        "Core proxy Grant verification rejected: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: VerifiedProxyGrantReport =
        serde_json::from_slice(&output.stdout).context("decode Core proxy Grant report")?;
    ensure!(
        read_envelope(grant)? == raw,
        "proxy Grant changed during Core verification"
    );
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    ensure!(
        report.schema_version == 1
            && report.ok
            && report.envelope_sha256 == format!("{:x}", Sha256::digest(&raw))
            && report.signing_key_id == trust.key_id
            && report.issuer_id == trust.issuer_id
            && report.environment_id == trust.environment_id
            && report.tenant_id == subject.tenant_id
            && report.device_id == subject.device_id
            && report.device_key_id == subject.device_key_id
            && report.device_public_key == device_public_key
            && report.node_pool_id == subject.node_pool_id
            && report.service_class == "CustomerPrivate"
            && report.service_permission == "private.connect"
            && report.service_permissions & 2 != 0
            && !report.route_policy_present
            && !report.dns_policy_present
            && report.issued_at_unix <= report.not_before_unix
            && report.not_before_unix <= report.refresh_after_unix
            && report.refresh_after_unix <= report.expires_at_unix
            && report.not_before_unix <= now
            && now < report.expires_at_unix
            && report.policy_generation != 0
            && report.entitlement_generation != 0,
        "Core proxy Grant report does not match expected authorization"
    );
    Ok(report)
}
fn canonical_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn read_envelope(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() > 0 && metadata.len() <= 8192,
        "proxy Grant must be a bounded regular envelope"
    );
    let mut raw = Vec::new();
    file.take(8193).read_to_end(&mut raw)?;
    ensure!(
        !raw.is_empty() && raw.len() <= 8192,
        "proxy Grant envelope size changed"
    );
    Ok(raw)
}

pub mod activation;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_is_private_connect_and_domain_separated() {
        let s = ProxyGrantSubject {
            tenant_id: Uuid::from_bytes([5; 16]),
            device_id: Uuid::from_bytes([7; 16]),
            device_key_id: Uuid::from_bytes([8; 16]),
            node_pool_id: Uuid::from_bytes([9; 16]),
        };
        let request = serde_json::to_value(ProxyGrantIssueRequest::new(&s, 1).unwrap()).unwrap();
        assert_eq!(request["service_permission"], "private.connect");
        assert!(request.get("route_policy").is_none());
        assert_ne!(s.cache_id().unwrap(), s.request_id(1).unwrap());
        assert!(s.request_id(0).is_err());
    }
}
