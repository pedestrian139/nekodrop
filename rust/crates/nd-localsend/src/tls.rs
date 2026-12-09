// SPDX-License-Identifier: GPL-2.0-only
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;

#[derive(Clone)]
pub struct TlsIdentity {
    pub fingerprint: String,
    pub server_config: Arc<ServerConfig>,
    pub client_config: Arc<ClientConfig>,
}

#[derive(Debug)]
struct AcceptAnyCert;

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

pub fn load_or_create_identity(dir: Option<&Path>) -> Result<TlsIdentity, String> {
    let cert_path = dir.map(|d| d.join("localsend-cert.der"));
    let key_path = dir.map(|d| d.join("localsend-key.der"));

    let (cert_der, key_der) = match (&cert_path, &key_path) {
        (Some(cp), Some(kp)) if cp.exists() && kp.exists() => {
            match (std::fs::read(cp), std::fs::read(kp)) {
                (Ok(c), Ok(k)) if !c.is_empty() && !k.is_empty() => (c, k),
                _ => generate_and_store(Some(cp.as_path()), Some(kp.as_path()))?,
            }
        }
        (cp, kp) => generate_and_store(cp.as_deref(), kp.as_deref())?,
    };

    let fingerprint = hex::encode_upper(Sha256::digest(&cert_der));
    let certs = vec![CertificateDer::from(cert_der)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls server cert: {e}"))?;

    let client_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls client versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();

    Ok(TlsIdentity {
        fingerprint,
        server_config: Arc::new(server_config),
        client_config: Arc::new(client_config),
    })
}

fn generate_and_store(
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut params = rcgen::CertificateParams::new(vec!["nekodrop.local".to_string()])
        .map_err(|e| format!("cert params: {e}"))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "nekodrop LocalSend");
    let key_pair = rcgen::KeyPair::generate().map_err(|e| format!("keygen: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("self_signed: {e}"))?;
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();

    if let (Some(cp), Some(kp)) = (cert_path, key_path) {
        if let Some(parent) = cp.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(cp, &cert_der);
        let _ = std::fs::write(kp, &key_der);
    }
    Ok((cert_der, key_der))
}
