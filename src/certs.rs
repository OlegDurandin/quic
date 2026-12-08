//! Local test PKI generation (`quic-bridge gen-certs`).
//!
//! Creates a private test CA plus leaf certificates for the bridge's TLS
//! termination and for the test HTTP/3 origin. Nothing is installed into any
//! system trust store; clients must be pointed at `ca.pem` explicitly
//! (e.g. `curl --cacert certs/ca.pem`).

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};

#[derive(Debug, Clone)]
pub struct GeneratedPki {
    pub ca_cert: PathBuf,
    pub bridge_cert: PathBuf,
    pub bridge_key: PathBuf,
    pub origin_cert: PathBuf,
    pub origin_key: PathBuf,
}

/// Generate a CA, a bridge certificate and an origin certificate for
/// `domains` (plus `localhost`, `127.0.0.1`, `::1`) into `dir`.
pub fn generate(dir: &Path, domains: &[String]) -> anyhow::Result<GeneratedPki> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;

    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.distinguished_name.push(
        DnType::CommonName,
        "quic-bridge local test CA (do not trust system-wide)",
    );
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key)?;

    let mut sans: Vec<String> = domains.to_vec();
    sans.extend(["localhost".into(), "127.0.0.1".into(), "::1".into()]);

    let leaf = |cn: &str| -> anyhow::Result<(String, String)> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(sans.clone())?;
        params.distinguished_name.push(DnType::CommonName, cn);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let cert = params.signed_by(&key, &ca)?;
        Ok((cert.pem(), key.serialize_pem()))
    };
    let (bridge_pem, bridge_key) = leaf("quic-bridge inbound TLS")?;
    let (origin_pem, origin_key) = leaf("quic-bridge test HTTP/3 origin")?;

    let out = GeneratedPki {
        ca_cert: dir.join("ca.pem"),
        bridge_cert: dir.join("bridge.pem"),
        bridge_key: dir.join("bridge-key.pem"),
        origin_cert: dir.join("origin.pem"),
        origin_key: dir.join("origin-key.pem"),
    };
    fs::write(&out.ca_cert, ca.pem())?;
    fs::write(&out.bridge_cert, bridge_pem)?;
    write_private(&out.bridge_key, &bridge_key)?;
    fs::write(&out.origin_cert, origin_pem)?;
    write_private(&out.origin_key, &origin_key)?;
    // The CA private key is intentionally not written: the CA only signs
    // these two leaves, so nothing else can ever be issued from it.
    Ok(out)
}

fn write_private(path: &Path, pem: &str) -> anyhow::Result<()> {
    fs::write(path, pem).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
