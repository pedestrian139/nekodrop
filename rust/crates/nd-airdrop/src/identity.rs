// SPDX-License-Identifier: GPL-2.0-only
//! The TLS identity: a self-signed certificate (made here, no OpenSSL needed)
//! or, for Contacts Only, the Apple ID AirDrop identity in NEKODROP_IDENTITY.
//!
//! The Apple ID folder holds certificate.der, key.pk8.der,
//! validation_record.cms, optionally intermediate.der and contact_hashes.txt.
//! With one, the certificate goes on TLS (both sides), the record is sent as
//! Receiver/SenderRecordData, and the owner's hash prefixes go into the
//! Bluetooth beacon, the way a Mac does.
use regex::bytes::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

const CERTIFICATE: &str = "certificate.self-signed.pem";
const KEY: &str = "key.self-signed.pem";

#[derive(Debug)]
pub struct IdentityError(pub String);
impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub fn default_keys_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("winawdl").join("keys")
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

type Chain = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// The self-signed pair, created on first use; one the Python engine made
/// with OpenSSL is reused, so the iPhone sees the same certificate.
pub fn self_signed(keys_dir: &Path) -> Result<Chain, IdentityError> {
    let cert_path = keys_dir.join(CERTIFICATE);
    let key_path = keys_dir.join(KEY);
    if cert_path.is_file() && key_path.is_file() {
        if let Ok(pair) = load_pem(&cert_path, &key_path) {
            return Ok(pair);
        }
        log::warn!("the stored self-signed certificate cannot be read; making a new one");
    }
    std::fs::create_dir_all(keys_dir).map_err(|e| IdentityError(format!("{}: {e}", keys_dir.display())))?;
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    let mut rng = rand::thread_rng();
    let key = rsa::RsaPrivateKey::new(&mut rng, 2048).map_err(|e| IdentityError(e.to_string()))?;
    let der = key.to_pkcs8_der().map_err(|e| IdentityError(e.to_string()))?;
    let pem = key.to_pkcs8_pem(LineEnding::LF).map_err(|e| IdentityError(e.to_string()))?;
    let pkcs8 = PrivatePkcs8KeyDer::from(der.as_bytes().to_vec());
    let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &rcgen::PKCS_RSA_SHA256)
        .map_err(|e| IdentityError(e.to_string()))?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| IdentityError(e.to_string()))?;
    params.distinguished_name.push(rcgen::DnType::CommonName, "AirDrop receiver");
    let cert = params.self_signed(&kp).map_err(|e| IdentityError(e.to_string()))?;
    std::fs::write(&cert_path, cert.pem()).map_err(|e| IdentityError(e.to_string()))?;
    std::fs::write(&key_path, pem.as_bytes()).map_err(|e| IdentityError(e.to_string()))?;
    Ok((vec![cert.der().clone()], PrivateKeyDer::Pkcs8(pkcs8)))
}

fn load_pem(cert: &Path, key: &Path) -> Result<Chain, IdentityError> {
    let e = |x: std::io::Error| IdentityError(x.to_string());
    let certs: Vec<_> = rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(cert).map_err(e)?))
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(key).map_err(e)?))
        .map_err(e)?
        .ok_or_else(|| IdentityError("no key".into()))?;
    if certs.is_empty() {
        return Err(IdentityError("no certificate".into()));
    }
    Ok((certs, key))
}

/// The Apple ID AirDrop identity, when NEKODROP_IDENTITY names a complete one.
pub struct AppleId {
    dir: PathBuf,
    pub contacts_only: bool,
}

static APPLE: OnceLock<Option<AppleId>> = OnceLock::new();

pub fn apple() -> Option<&'static AppleId> {
    APPLE
        .get_or_init(|| {
            let dir = PathBuf::from(std::env::var_os("NEKODROP_IDENTITY")?);
            let present = ["certificate.der", "key.pk8.der", "validation_record.cms"].iter().all(|n| dir.join(n).is_file());
            present.then(|| AppleId { dir, contacts_only: std::env::var("NEKODROP_RECEIVE").as_deref() == Ok("contacts") })
        })
        .as_ref()
}

impl AppleId {
    fn read(&self, name: &str) -> Option<Vec<u8>> {
        std::fs::read(self.dir.join(name)).ok()
    }

    /// The validation record, read fresh: appleid.exe renews it while we run.
    pub fn record(&self) -> Option<Vec<u8>> {
        self.read("validation_record.cms")
    }

    pub fn chain(&self) -> Option<Chain> {
        let mut certs = vec![CertificateDer::from(self.read("certificate.der")?)];
        if let Some(i) = self.read("intermediate.der") {
            certs.push(CertificateDer::from(i));
        }
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.read("key.pk8.der")?));
        Some((certs, key))
    }

    pub fn contacts(&self) -> HashSet<String> {
        let Some(text) = self.read("contact_hashes.txt") else { return HashSet::new() };
        String::from_utf8_lossy(&text)
            .lines()
            .map(|l| l.trim().to_lowercase())
            .filter(|l| l.len() == 64)
            .collect()
    }

    /// Whether a sender's record belongs to the owner or a contact.
    pub fn is_contact(&self, sender_record: Option<&[u8]>) -> bool {
        let Some(sr) = sender_record.filter(|r| !r.is_empty()) else { return false };
        if let (Some(own), Some(theirs)) = (self.record().as_deref().and_then(alt_dsid), alt_dsid(sr)) {
            if own == theirs {
                return true;
            }
        }
        let (emails, phones) = record_hashes(sr);
        let known = self.contacts();
        emails.iter().chain(phones.iter()).any(|h| known.contains(h))
    }

    /// The beacon's four two-byte prefixes as 16 hex digits.
    pub fn ble_hashes(&self) -> String {
        let (emails, phones) = record_hashes(&self.record().unwrap_or_default());
        let first2 = |v: &Vec<String>, i: usize| v.get(i).map(|h| h[..4].to_string()).unwrap_or_else(|| "0000".into());
        format!("{}{}{}{}", first2(&emails, 0), first2(&phones, 0), first2(&emails, 0), first2(&emails, 1))
    }
}

fn hex_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"<string>\s*([0-9A-Fa-f]{64})\s*</string>").unwrap())
}
fn data_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"<data>\s*([A-Za-z0-9+/=\s]+?)\s*</data>").unwrap())
}

fn array<'a>(blob: &'a [u8], key: &[u8]) -> &'a [u8] {
    let needle = [b"<key>".as_slice(), key, b"</key>"].concat();
    let Some(at) = find(blob, &needle, 0) else { return b"" };
    let Some(start) = find(blob, b"<array>", at) else { return b"" };
    let Some(end) = find(blob, b"</array>", start) else { return b"" };
    &blob[start..end]
}

fn find(h: &[u8], n: &[u8], from: usize) -> Option<usize> {
    h.get(from..)?.windows(n.len()).position(|w| w == n).map(|p| p + from)
}

fn hashes(body: &[u8]) -> Vec<String> {
    use base64::Engine;
    let mut out: Vec<String> = hex_re().captures_iter(body).map(|c| String::from_utf8_lossy(&c[1]).to_lowercase()).collect();
    for c in data_re().captures_iter(body) {
        let compact: Vec<u8> = c[1].iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
        if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(compact) {
            if raw.len() == 32 {
                out.push(hex::encode(raw));
            }
        }
    }
    out
}

/// (email hashes, phone hashes) a record vouches for. Read without checking it.
pub fn record_hashes(blob: &[u8]) -> (Vec<String>, Vec<String>) {
    if blob.is_empty() {
        return (vec![], vec![]);
    }
    (hashes(array(blob, b"ValidatedEmailHashes")), hashes(array(blob, b"ValidatedPhoneHashes")))
}

pub fn alt_dsid(blob: &[u8]) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let re = R.get_or_init(|| Regex::new(r"<key>altDsID</key>\s*<string>\s*([^<]+?)\s*</string>").unwrap());
    re.captures(blob).map(|c| String::from_utf8_lossy(&c[1]).into_owned())
}

/// Whether the receiver answers this sender: always for Everyone; for
/// Contacts Only, the owner's devices and contacts.
pub fn allowed(sender_record: Option<&[u8]>) -> bool {
    match apple() {
        Some(a) if a.contacts_only => a.is_contact(sender_record),
        _ => true,
    }
}

pub fn is_contact(sender_record: Option<&[u8]>) -> bool {
    apple().is_some_and(|a| a.is_contact(sender_record))
}

pub fn record() -> Option<Vec<u8>> {
    apple().and_then(|a| a.record())
}

pub fn server_config(keys_dir: &Path) -> Result<Arc<ServerConfig>, IdentityError> {
    let builder = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| IdentityError(e.to_string()))?
        .with_no_client_auth();
    if let Some((certs, key)) = apple().and_then(|a| a.chain()) {
        match builder.clone().with_single_cert(certs, key) {
            Ok(c) => return Ok(Arc::new(tune_server(c))),
            Err(e) => log::warn!("Apple ID identity unusable, staying anonymous: {e}"),
        }
    }
    let (certs, key) = self_signed(keys_dir)?;
    let c = builder.with_single_cert(certs, key).map_err(|e| IdentityError(e.to_string()))?;
    Ok(Arc::new(tune_server(c)))
}

fn tune_server(mut c: ServerConfig) -> ServerConfig {
    c.max_fragment_size = None;
    c.send_tls13_tickets = 0;
    c
}

/// Senders present no client certificate unless they have an Apple ID one:
/// an iPhone rejects a self-signed one with "bad certificate".
pub fn client_config() -> Arc<ClientConfig> {
    let b = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny));
    if let Some((certs, key)) = apple().and_then(|a| a.chain()) {
        match b.clone().with_client_auth_cert(certs, key) {
            Ok(c) => return Arc::new(c),
            Err(e) => log::warn!("Apple ID identity unusable for sending: {e}"),
        }
    }
    Arc::new(b.with_no_client_auth())
}

/// Receivers present self-signed certificates; nothing vouches for them, so
/// none is checked (as the AirDrop protocol itself does for Everyone).
#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}
