//! TLS material for QUIC: dev ephemeral certs + production PEM (files/inline).

use std::fs;
use std::path::Path;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, ServerConfig};

use crate::camouflage::CamouflageStrategy;
use crate::profile::{TlsMode, TlsSpec};

pub const ALPN_H3: &[u8] = b"h3";

pub fn server_alpns(legacy: bool) -> Vec<Vec<u8>> {
    // Clients predating H3 advertised both ALPNs but always spoke dodo/0.
    // Current clients offer exactly the protocol they intend to use.
    if legacy {
        vec![ALPN_DODO_0.to_vec(), ALPN_H3.to_vec()]
    } else {
        vec![ALPN_H3.to_vec()]
    }
}

pub const ALPN_DODO_0: &[u8] = b"dodo/0";

pub struct DevCert {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

pub fn generate_dev_cert(common_name: &str) -> Result<DevCert, rcgen::Error> {
    let mut params = rcgen::CertificateParams::new(vec![common_name.to_string()])?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    let key_pair = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    Ok(DevCert {
        cert_chain: vec![cert_der],
        key,
    })
}

pub fn server_config(dev: DevCert) -> Result<Arc<ServerConfig>, rustls::Error> {
    server_config_from_cert_key(dev.cert_chain, dev.key)
}

pub fn server_config_from_cert_key(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let mut cfg = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    cfg.alpn_protocols = vec![ALPN_DODO_0.to_vec()];
    Ok(Arc::new(cfg))
}

#[derive(Debug, thiserror::Error)]
pub enum TlsMaterialError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("pem: {0}")]
    Pem(String),
    #[error("{0}")]
    Msg(String),
}

/// Loaded server identity (cert chain + private key).
pub struct ServerTlsMaterial {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

/// Loaded client trust anchors (CA certs).
pub struct ClientTlsMaterial {
    pub roots: RootCertStore,
}

pub fn parse_certs_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsMaterialError> {
    let mut reader = std::io::Cursor::new(pem);
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsMaterialError::Pem(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsMaterialError::Pem("no certificates in PEM".into()));
    }
    Ok(certs)
}

pub fn parse_key_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TlsMaterialError> {
    let mut reader = std::io::Cursor::new(pem);
    loop {
        match rustls_pemfile::read_one(&mut reader)
            .map_err(|e| TlsMaterialError::Pem(e.to_string()))?
        {
            Some(rustls_pemfile::Item::Pkcs8Key(k)) => {
                return Ok(PrivateKeyDer::Pkcs8(k));
            }
            Some(rustls_pemfile::Item::Pkcs1Key(k)) => {
                return Ok(PrivateKeyDer::Pkcs1(k));
            }
            Some(rustls_pemfile::Item::Sec1Key(k)) => {
                return Ok(PrivateKeyDer::Sec1(k));
            }
            None => break,
            _ => continue,
        }
    }
    Err(TlsMaterialError::Pem("no private key in PEM".into()))
}

fn read_pem_or_path(
    inline: Option<&str>,
    path: Option<&Path>,
) -> Result<Vec<u8>, TlsMaterialError> {
    if let Some(s) = inline {
        if !s.trim().is_empty() {
            return Ok(s.as_bytes().to_vec());
        }
    }
    if let Some(p) = path {
        return Ok(fs::read(p)?);
    }
    Err(TlsMaterialError::Msg(
        "need inline PEM or path for TLS material".into(),
    ))
}

/// Resolve server TLS from profile (`dev` | `files` | `inline`).
pub fn server_material_from_spec(tls: &TlsSpec) -> Result<ServerTlsMaterial, TlsMaterialError> {
    let mode = tls.effective_mode().map_err(TlsMaterialError::Msg)?;
    match mode {
        TlsMode::Dev => {
            let dev =
                generate_dev_cert("localhost").map_err(|e| TlsMaterialError::Msg(e.to_string()))?;
            Ok(ServerTlsMaterial {
                cert_chain: dev.cert_chain,
                key: dev.key,
            })
        }
        TlsMode::Files | TlsMode::Inline => {
            let cert_pem = read_pem_or_path(tls.cert_pem.as_deref(), tls.cert.as_deref())?;
            let key_pem = read_pem_or_path(tls.key_pem.as_deref(), tls.key.as_deref())?;
            Ok(ServerTlsMaterial {
                cert_chain: parse_certs_pem(&cert_pem)?,
                key: parse_key_pem(&key_pem)?,
            })
        }
    }
}

/// Resolve client CA roots from profile. `Dev` returns empty roots (caller uses skip-verify).
pub fn client_material_from_spec(tls: &TlsSpec) -> Result<ClientTlsMaterial, TlsMaterialError> {
    let mode = tls.effective_mode().map_err(TlsMaterialError::Msg)?;
    match mode {
        TlsMode::Dev => Ok(ClientTlsMaterial {
            roots: RootCertStore::empty(),
        }),
        TlsMode::Files | TlsMode::Inline => {
            let ca_pem = read_pem_or_path(tls.ca_pem.as_deref(), tls.ca.as_deref())?;
            let certs = parse_certs_pem(&ca_pem)?;
            let mut roots = RootCertStore::empty();
            for c in certs {
                roots
                    .add(c)
                    .map_err(|e| TlsMaterialError::Msg(e.to_string()))?;
            }
            if roots.is_empty() {
                return Err(TlsMaterialError::Msg("CA store empty".into()));
            }
            Ok(ClientTlsMaterial { roots })
        }
    }
}

/// DEV ONLY — skips all server certificate verification.
#[derive(Debug)]
struct SkipServerVerification;

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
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

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn insecure_client_config() -> Arc<ClientConfig> {
    insecure_client_config_with(&crate::camouflage::NoOpCamouflage)
}

pub fn insecure_client_config_with(camouflage: &dyn CamouflageStrategy) -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    cfg.alpn_protocols = camouflage.alpn_list(ALPN_DODO_0);
    Arc::new(cfg)
}

/// Production client config: verify against private CA roots.
pub fn verifying_client_config_with(
    roots: RootCertStore,
    camouflage: &dyn CamouflageStrategy,
) -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = camouflage.alpn_list(ALPN_DODO_0);
    Arc::new(cfg)
}

/// Build client config from TLS mode + camouflage + optional ECH.
///
/// **QUIC/quinn note:** `ech_grease` / Enable must stay `false` for dial paths that
/// convert this config into `quinn::crypto::rustls::QuicClientConfig` — quinn 0.11
/// panics in `start_session` when ECH is set. Use ECH only in unit tests that do
/// not dial QUIC, until quinn supports rustls ECH.
pub fn build_client_config(
    tls: &TlsSpec,
    camouflage: &dyn CamouflageStrategy,
    ech_grease: bool,
    ech_config_list: Option<&[u8]>,
) -> Result<Arc<ClientConfig>, TlsMaterialError> {
    let mode = tls.effective_mode().map_err(TlsMaterialError::Msg)?;
    match mode {
        TlsMode::Dev => {
            let _ = (ech_grease, ech_config_list);
            Ok(insecure_client_config_with(camouflage))
        }
        TlsMode::Files | TlsMode::Inline => {
            let mat = client_material_from_spec(tls)?;
            let has_list = ech_config_list.map(|b| !b.is_empty()).unwrap_or(false);
            if has_list || ech_grease {
                use rand_core::{OsRng, RngCore};
                use rustls::client::{EchConfig, EchGreaseConfig, EchMode};
                use rustls::crypto::hpke::HpkePublicKey;
                use rustls::pki_types::EchConfigListBytes;

                let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                // rustls `with_ech` requires `WantsVersions` and restricts to TLS 1.3 internally.
                let builder = ClientConfig::builder_with_provider(provider);
                let after_ech = if has_list {
                    let bytes = ech_config_list.unwrap();
                    let suites = rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
                    let ech = EchConfig::new(EchConfigListBytes::from(bytes.to_vec()), suites)
                        .map_err(|e| TlsMaterialError::Msg(e.to_string()))?;
                    builder
                        .with_ech(EchMode::Enable(ech))
                        .map_err(|e| TlsMaterialError::Msg(e.to_string()))?
                } else {
                    let suite = rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES[0];
                    let mut placeholder_bytes = vec![0u8; 32];
                    OsRng.fill_bytes(&mut placeholder_bytes);
                    let placeholder = HpkePublicKey(placeholder_bytes);
                    let grease_cfg = EchGreaseConfig::new(suite, placeholder);
                    builder
                        .with_ech(EchMode::Grease(grease_cfg))
                        .map_err(|e| TlsMaterialError::Msg(e.to_string()))?
                };
                let mut cfg = after_ech
                    .with_root_certificates(mat.roots)
                    .with_no_client_auth();
                cfg.alpn_protocols = camouflage.alpn_list(ALPN_DODO_0);
                Ok(Arc::new(cfg))
            } else {
                Ok(verifying_client_config_with(mat.roots, camouflage))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_cert_builds_server_config() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dev = generate_dev_cert("localhost").unwrap();
        let _ = server_config(dev).unwrap();
    }

    #[test]
    fn ech_grease_client_config_builds() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["www.test.example".into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "www.test.example");
        let cert = params.self_signed(&key_pair).unwrap();
        let tls = crate::TlsSpec {
            mode: crate::TlsMode::Inline,
            ca_pem: Some(cert.pem()),
            ..Default::default()
        };
        let cam = crate::camouflage::ChromeQuicV1Camouflage {
            server_name: "www.test.example".into(),
        };
        let cfg = build_client_config(&tls, &cam, true, None).unwrap();
        assert!(!cfg.alpn_protocols.is_empty());
    }

    #[test]
    fn effective_mode_rejects_dev_with_material() {
        let tls = crate::TlsSpec {
            mode: crate::TlsMode::Dev,
            ca_pem: Some("dummy".into()),
            ..Default::default()
        };
        assert!(client_material_from_spec(&tls).is_err());
        assert!(server_material_from_spec(&tls).is_err());
        assert!(
            build_client_config(&tls, &crate::camouflage::NoOpCamouflage, false, None).is_err()
        );
    }
}
