use super::{verify_proxy_grant_via_core, ProxyGrantSubject, ProxyGrantTrust};
use anyhow::{ensure, Context, Result};
use nix::libc;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::SocketAddr,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub const H2_PROFILE_DIGEST: &str =
    "8065837274a2d239a2c91f5d35495cf808dae2864e48f86b6a21f1cb05251d66";
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyForward {
    pub local: SocketAddr,
    pub target: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyActivationSpec {
    pub schema_version: u16,
    pub generation: u64,
    pub subject: ProxyGrantSubject,
    pub trust: ProxyGrantTrust,
    pub server: SocketAddr,
    pub server_name: String,
    pub server_pin_sha256: String,
    pub profile_digest: String,
    pub target_allowlist: Vec<String>,
    pub forwards: Vec<ProxyForward>,
}

/// Durable local evidence for one proxy Grant activation. This is deliberately
/// not part of RuntimeConfiguration: Cloud does not currently deliver proxy
/// listener or target authorization fields, so callers must provide this
/// complete authenticated spec before staging a proxy generation.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyActivationLease {
    pub schema_version: u16,
    pub generation: u64,
    pub grant_id: uuid::Uuid,
    pub refresh_after_unix: u64,
    pub expires_at_unix: u64,
    pub state: String,
}

impl ProxyActivationLease {
    fn from_report(generation: u64, report: &super::VerifiedProxyGrantReport) -> Self {
        Self {
            schema_version: 1,
            generation,
            grant_id: report.grant_id,
            refresh_after_unix: report.refresh_after_unix,
            expires_at_unix: report.expires_at_unix,
            state: "staged".into(),
        }
    }

    fn validate(&self, generation: u64) -> Result<()> {
        ensure!(
            self.schema_version == 1
                && generation != 0
                && self.generation == generation
                && !self.grant_id.is_nil()
                && self.refresh_after_unix > 0
                && self.refresh_after_unix < self.expires_at_unix
                && matches!(self.state.as_str(), "staged" | "withdrawn"),
            "proxy activation lease is invalid"
        );
        Ok(())
    }
}

/// Reconcile a staged proxy generation without starting a process. Expired or
/// malformed state is withdrawn fail-closed; a generation is ready only when
/// its lease and Core readiness marker are both present and valid.
pub fn reconcile_lease(state: &Path, generation: u64, now_unix: u64) -> Result<bool> {
    ensure!(
        generation != 0,
        "proxy activation generation must be nonzero"
    );
    let directory = state.join(format!("generation-{generation}"));
    let lease_path = directory.join("lease-v1.json");
    let readiness = directory.join("readiness.json");
    let bytes = match fs::read(&lease_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let mut lease: ProxyActivationLease = match serde_json::from_slice(&bytes) {
        Ok(lease) => lease,
        Err(error) => {
            let _ = fs::remove_file(&readiness);
            return Err(error).context("parse proxy activation lease");
        }
    };
    if let Err(error) = lease.validate(generation) {
        let _ = fs::remove_file(&readiness);
        return Err(error);
    }
    if lease.state == "withdrawn" || now_unix >= lease.expires_at_unix {
        lease.state = "withdrawn".into();
        atomic_private_json(&lease_path, &lease)?;
        let _ = fs::remove_file(readiness);
        return Ok(false);
    }
    Ok(readiness.is_file())
}

/// Reconcile every locally staged proxy generation after a Runtime restart.
/// Unknown files are ignored, while malformed lease state fails closed.
pub fn reconcile_all_leases(state: &Path, now_unix: u64) -> Result<usize> {
    let mut withdrawn = 0;
    let entries = match fs::read_dir(state) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(generation) = name.strip_prefix("generation-") else {
            continue;
        };
        let Ok(generation) = generation.parse::<u64>() else {
            continue;
        };
        if !reconcile_lease(state, generation, now_unix)? {
            let lease_path = entry.path().join("lease-v1.json");
            if lease_path.is_file() {
                withdrawn += 1;
            }
        }
    }
    Ok(withdrawn)
}
pub struct PreparedProxyActivation {
    child: Child,
    readiness: PathBuf,
    lease: PathBuf,
    stop: Option<JoinHandle<()>>,
    stop_requested: Arc<AtomicBool>,
}
impl PreparedProxyActivation {
    pub fn prepare(
        core: &Path,
        state: &Path,
        spec: ProxyActivationSpec,
        grant: &Path,
        device_signing_seed: &[u8; 32],
    ) -> Result<Self> {
        validate_spec(&spec)?;
        let report = verify_proxy_grant_via_core(
            core,
            grant,
            &spec.trust,
            &spec.subject,
            &hex(device_signing_seed),
        )?;
        ensure!(
            spec.forwards.iter().all(|forward| spec
                .target_allowlist
                .iter()
                .any(|target| target == &forward.target)),
            "proxy forward target is not in signed target allowlist"
        );
        let generation = state.join(format!("generation-{}", spec.generation));
        fs::create_dir_all(&generation)?;
        let grant_path = generation.join("grant.bin");
        let key_path = generation.join("device.key");
        let config_path = generation.join("client.toml");
        let readiness = generation.join("readiness.json");
        let lease_path = generation.join("lease-v1.json");
        let lease = ProxyActivationLease::from_report(spec.generation, &report);
        atomic_private_json(&lease_path, &lease)?;
        write_private(&grant_path, &fs::read(grant)?)?;
        write_private(&key_path, device_signing_seed)?;
        write_private(
            &config_path,
            render_client_config(&spec, &grant_path, &key_path)?.as_bytes(),
        )?;
        let child = Command::new(core)
            .args(["client", "--config"])
            .arg(&config_path)
            .env("CANDY_READY_FILE", &readiness)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .context("start proxy H2 Core process")?;
        let pid = child.id();
        let start_tick = process_start_tick(pid).context("read proxy process start tick")?;
        let expires = report.expires_at_unix;
        let watched = readiness.clone();
        let watched_lease = lease_path.clone();
        let stop_requested = Arc::new(AtomicBool::new(false));
        let watchdog_stop = Arc::clone(&stop_requested);
        let stop = thread::spawn(move || {
            while unix_now() < expires
                && !watchdog_stop.load(Ordering::Acquire)
                && process_matches(pid, start_tick)
            {
                thread::sleep(Duration::from_millis(100));
            }
            if watchdog_stop.load(Ordering::Acquire) {
                return;
            }
            if process_matches(pid, start_tick) {
                unsafe { libc::kill(-(pid as i32), libc::SIGTERM) };
            }
            withdraw_lease(&watched_lease, &watched);
        });
        Ok(Self {
            child,
            readiness,
            lease: lease_path,
            stop: Some(stop),
            stop_requested,
        })
    }
    pub fn readiness_path(&self) -> &Path {
        &self.readiness
    }
    pub fn stop(mut self) -> Result<()> {
        self.stop_requested.store(true, Ordering::Release);
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGTERM) };
        let _ = self.child.wait();
        if let Some(stop) = self.stop.take() {
            let _ = stop.join();
        }
        withdraw_lease(&self.lease, &self.readiness);
        Ok(())
    }
}
impl Drop for PreparedProxyActivation {
    fn drop(&mut self) {
        self.stop_requested.store(true, Ordering::Release);
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGTERM) };
        let _ = self.child.wait();
        withdraw_lease(&self.lease, &self.readiness);
    }
}

fn withdraw_lease(lease_path: &Path, readiness: &Path) {
    let _ = fs::remove_file(readiness);
    if let Ok(bytes) = fs::read(lease_path) {
        if let Ok(mut lease) = serde_json::from_slice::<ProxyActivationLease>(&bytes) {
            lease.state = "withdrawn".into();
            let _ = atomic_private_json(lease_path, &lease);
        }
    }
}

fn atomic_private_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path
        .parent()
        .context("proxy activation lease has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options.open(&temporary)?;
        file.write_all(&serde_json::to_vec(value)?)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok::<_, anyhow::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
fn validate_spec(spec: &ProxyActivationSpec) -> Result<()> {
    ensure!(
        spec.schema_version == 1 && spec.generation != 0,
        "proxy activation schema or generation is invalid"
    );
    ensure!(
        spec.profile_digest == H2_PROFILE_DIGEST,
        "proxy activation requires frozen tcp-h2-v1 digest"
    );
    ensure!(
        !spec.server_name.is_empty() && spec.server_name.len() <= 253,
        "proxy activation server_name invalid"
    );
    ensure!(
        spec.server_pin_sha256.len() == 64
            && spec
                .server_pin_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "proxy activation server pin invalid"
    );
    ensure!(
        !spec.target_allowlist.is_empty() && !spec.forwards.is_empty(),
        "proxy activation requires target allowlist and TCP forwards"
    );
    ensure!(
        spec.target_allowlist.iter().all(|target| {
            !target.is_empty() && !target.contains('*') && !target.chars().any(char::is_whitespace)
        }),
        "proxy activation target allowlist must contain exact non-wildcard targets"
    );
    ensure!(
        spec.forwards.iter().all(|forward| {
            !forward.target.is_empty()
                && !forward.target.contains('*')
                && !forward.target.chars().any(char::is_whitespace)
                && spec
                    .target_allowlist
                    .iter()
                    .any(|target| target == &forward.target)
        }),
        "proxy forward target is not an exact allowlisted target"
    );
    Ok(())
}
fn render_client_config(spec: &ProxyActivationSpec, grant: &Path, key: &Path) -> Result<String> {
    let quote = |v: &str| serde_json::to_string(v).map_err(anyhow::Error::from);
    let forwards = spec
        .forwards
        .iter()
        .map(|f| {
            format!(
                "[[forwards]]\nnetwork=\"tcp\"\nlocal={}\ntarget={}\n",
                quote(&f.local.to_string()).unwrap(),
                quote(&f.target).unwrap()
            )
        })
        .collect::<String>();
    Ok(format!("server={}\nserver_name={}\nserver_pin={}\nkey_id={}\nsecret=\"\"\nauth_profile=\"cloud_grant_v1\"\n[cloud_auth]\ngrant_envelope_path={}\ndevice_signing_key_path={}\n[transport]\ncarrier=\"tcp\"\n[h2]\nprofile_digest=\"{}\"\n{}",quote(&spec.server.to_string())?,quote(&spec.server_name)?,quote(&format!("sha256:{}",spec.server_pin_sha256))?,quote(&spec.subject.device_key_id.to_string())?,quote(grant.to_str().context("grant path not UTF-8")?)?,quote(key.to_str().context("key path not UTF-8")?)?,H2_PROFILE_DIGEST,forwards))
}
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("activation path has no parent")?;
    fs::create_dir_all(parent)?;
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    let mut file = options.open(path)?;
    use std::io::Write;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_secs())
}

fn process_start_tick(pid: u32) -> Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .with_context(|| format!("read /proc/{pid}/stat"))?;
    let (_, fields) = stat
        .rsplit_once(") ")
        .context("parse process stat command name")?;
    fields
        .split_whitespace()
        .nth(19)
        .context("process stat has no start tick")?
        .parse()
        .context("parse process start tick")
}

fn process_matches(pid: u32, expected_start_tick: u64) -> bool {
    if pid == 0 {
        return false;
    }
    if unsafe { libc::kill(pid as i32, 0) } != 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let Some((_, fields)) = stat.rsplit_once(") ") else {
            return false;
        };
        fields.split_whitespace().next() != Some("Z")
            && fields
                .split_whitespace()
                .nth(19)
                .and_then(|value| value.parse::<u64>().ok())
                == Some(expected_start_tick)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = expected_start_tick;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    #[test]
    fn target_allowlist_is_required() {
        let spec = ProxyActivationSpec {
            schema_version: 1,
            generation: 1,
            subject: ProxyGrantSubject {
                tenant_id: Uuid::from_bytes([5; 16]),
                device_id: Uuid::from_bytes([7; 16]),
                device_key_id: Uuid::from_bytes([8; 16]),
                node_pool_id: Uuid::from_bytes([9; 16]),
            },
            trust: ProxyGrantTrust {
                key_id: "x".into(),
                public_key: "cd".repeat(32),
                issuer_id: Uuid::from_bytes([2; 16]),
                environment_id: Uuid::from_bytes([3; 16]),
            },
            server: "192.0.2.1:443".parse().unwrap(),
            server_name: "proxy.example".into(),
            server_pin_sha256: "ab".repeat(32),
            profile_digest: H2_PROFILE_DIGEST.into(),
            target_allowlist: Vec::new(),
            forwards: vec![],
        };
        assert!(validate_spec(&spec).is_err());
    }

    #[test]
    fn target_and_pin_validation_is_canonical_and_fail_closed() {
        let mut spec = ProxyActivationSpec {
            schema_version: 1,
            generation: 1,
            subject: ProxyGrantSubject {
                tenant_id: Uuid::from_bytes([5; 16]),
                device_id: Uuid::from_bytes([7; 16]),
                device_key_id: Uuid::from_bytes([8; 16]),
                node_pool_id: Uuid::from_bytes([9; 16]),
            },
            trust: ProxyGrantTrust {
                key_id: "x".into(),
                public_key: "cd".repeat(32),
                issuer_id: Uuid::from_bytes([2; 16]),
                environment_id: Uuid::from_bytes([3; 16]),
            },
            server: "192.0.2.1:443".parse().unwrap(),
            server_name: "proxy.example".into(),
            server_pin_sha256: "ab".repeat(32),
            profile_digest: H2_PROFILE_DIGEST.into(),
            target_allowlist: vec!["example.com:443".into()],
            forwards: vec![ProxyForward {
                local: "127.0.0.1:17771".parse().unwrap(),
                target: "example.com:443".into(),
            }],
        };
        assert!(validate_spec(&spec).is_ok());
        spec.server_pin_sha256 = "AB".repeat(32);
        assert!(validate_spec(&spec).is_err());
        spec.server_pin_sha256 = "ab".repeat(32);
        spec.target_allowlist = vec!["*.example.com:443".into()];
        assert!(validate_spec(&spec).is_err());
        spec.target_allowlist = vec!["example.com:443".into()];
        spec.forwards[0].target = "example.com: 443".into();
        assert!(validate_spec(&spec).is_err());
    }

    #[test]
    fn expired_lease_withdraws_readiness_and_persists_withdrawn_state() {
        let directory = tempfile::tempdir().unwrap();
        let generation = directory.path().join("generation-7");
        fs::create_dir_all(&generation).unwrap();
        fs::write(generation.join("readiness.json"), b"ready\n").unwrap();
        let lease = ProxyActivationLease {
            schema_version: 1,
            generation: 7,
            grant_id: Uuid::from_bytes([9; 16]),
            refresh_after_unix: 10,
            expires_at_unix: 20,
            state: "staged".into(),
        };
        atomic_private_json(&generation.join("lease-v1.json"), &lease).unwrap();

        assert!(!reconcile_lease(directory.path(), 7, 20).unwrap());
        assert!(!generation.join("readiness.json").exists());
        let withdrawn: ProxyActivationLease =
            serde_json::from_slice(&fs::read(generation.join("lease-v1.json")).unwrap()).unwrap();
        assert_eq!(withdrawn.state, "withdrawn");
    }

    #[test]
    fn malformed_lease_fails_closed_without_readiness() {
        let directory = tempfile::tempdir().unwrap();
        let generation = directory.path().join("generation-8");
        fs::create_dir_all(&generation).unwrap();
        fs::write(
            generation.join("lease-v1.json"),
            br#"{"schema_version":1,"generation":8,"state":"staged"}"#,
        )
        .unwrap();
        fs::write(generation.join("readiness.json"), b"ready\n").unwrap();

        assert!(reconcile_lease(directory.path(), 8, 1).is_err());
        assert!(!generation.join("readiness.json").exists());
    }

    #[test]
    fn watchdog_liveness_probe_detects_an_exited_process() {
        let mut child = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        let pid = child.id();
        let start_tick = process_start_tick(pid).unwrap();
        assert!(process_matches(pid, start_tick));
        child.wait().unwrap();
        assert!(!process_matches(pid, start_tick));
    }

    #[test]
    fn reconcile_all_leases_withdraws_expired_generations() {
        let directory = tempfile::tempdir().unwrap();
        let generation = directory.path().join("generation-9");
        fs::create_dir_all(&generation).unwrap();
        fs::write(generation.join("readiness.json"), b"ready\n").unwrap();
        let lease = ProxyActivationLease {
            schema_version: 1,
            generation: 9,
            grant_id: Uuid::from_bytes([8; 16]),
            refresh_after_unix: 10,
            expires_at_unix: 20,
            state: "staged".into(),
        };
        atomic_private_json(&generation.join("lease-v1.json"), &lease).unwrap();

        assert_eq!(reconcile_all_leases(directory.path(), 20).unwrap(), 1);
        assert!(!generation.join("readiness.json").exists());
    }
}
