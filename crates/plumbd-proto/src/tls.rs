//! Shared `rustls` (ring) TLS client and server configuration builders.

use crate::{ProtoError, Result};
use plumbd_core::Endpoint;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, ring},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::sync::{Arc, OnceLock};

/// Shared `ring`-backed [`CryptoProvider`] so cross-platform mobile and desktop
/// builds never require an external C/ASM toolchain.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            #[expect(
                deprecated,
                reason = "ring provider keeps cross-platform builds free of C/ASM toolchains"
            )]
            Arc::new(ring::default_provider())
        })
        .clone()
}

/// Build a [`RootCertStore`] seeded with `webpki-roots` plus optional extra PEM CA certs.
pub fn root_store(extra_ca_pem: Option<&[u8]>) -> Result<Arc<RootCertStore>> {
    let mut store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(pem) = extra_ca_pem {
        let mut added = 0usize;
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert =
                cert.map_err(|err| ProtoError::InvalidConfig(format!("invalid CA PEM: {err}")))?;
            store
                .add(cert)
                .map_err(|err| ProtoError::InvalidConfig(format!("invalid CA cert: {err}")))?;
            added += 1;
        }
        if added == 0 {
            return Err(ProtoError::InvalidConfig(
                "extra CA PEM contained no certificates".into(),
            ));
        }
    }
    Ok(Arc::new(store))
}

/// Derive a TLS [`ServerName`] from an explicit override or an [`Endpoint`].
pub fn server_name(override_sni: Option<&str>, endpoint: &Endpoint) -> Result<ServerName<'static>> {
    if let Some(sni) = override_sni {
        return ServerName::try_from(sni.to_owned())
            .map_err(|_| ProtoError::InvalidConfig(format!("invalid TLS server name '{sni}'")));
    }
    match endpoint {
        Endpoint::Ip(addr) => Ok(ServerName::IpAddress(addr.ip().into())),
        Endpoint::Domain { host, .. } => ServerName::try_from(host.clone())
            .map_err(|_| ProtoError::InvalidConfig(format!("invalid TLS server name '{host}'"))),
    }
}

/// Derive and validate a TLS SNI string (for APIs like Quinn `Endpoint::connect`
/// that accept `&str`) from an explicit override or an [`Endpoint`].
pub fn server_name_str(override_sni: Option<&str>, endpoint: &Endpoint) -> Result<String> {
    if let Some(sni) = override_sni {
        ServerName::try_from(sni)
            .map_err(|_| ProtoError::InvalidConfig(format!("invalid TLS server name '{sni}'")))?;
        return Ok(sni.to_owned());
    }
    match endpoint {
        Endpoint::Ip(addr) => Ok(addr.ip().to_string()),
        Endpoint::Domain { host, .. } => {
            ServerName::try_from(host.as_str()).map_err(|_| {
                ProtoError::InvalidConfig(format!("invalid TLS server name '{host}'"))
            })?;
            Ok(host.clone())
        }
    }
}

fn build_client_config(
    extra_ca_pem: Option<&[u8]>,
    alpn_protocols: Vec<Vec<u8>>,
    tls13_only: bool,
) -> Result<ClientConfig> {
    let roots = root_store(extra_ca_pem)?;
    let builder = ClientConfig::builder_with_provider(crypto_provider());
    let builder = if tls13_only {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(|err| ProtoError::InvalidConfig(format!("TLS client versions: {err}")))?;
    let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

/// Build a `rustls::ClientConfig` with optional custom CA roots and ALPN protocols.
pub fn client_config(
    extra_ca_pem: Option<&[u8]>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ClientConfig> {
    build_client_config(extra_ca_pem, alpn_protocols, false)
}

/// Build a TLS 1.3-only `rustls::ClientConfig` with optional custom CA roots and ALPN protocols.
pub fn client_config_tls13(
    extra_ca_pem: Option<&[u8]>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ClientConfig> {
    build_client_config(extra_ca_pem, alpn_protocols, true)
}

fn parse_server_identity(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| ProtoError::InvalidConfig(format!("invalid server cert PEM: {err}")))?;
    if certs.is_empty() {
        return Err(ProtoError::InvalidConfig(
            "server certificate PEM is empty".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|err| ProtoError::InvalidConfig(format!("invalid server key PEM: {err}")))?;
    Ok((certs, key))
}

fn build_server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    alpn_protocols: Vec<Vec<u8>>,
    tls13_only: bool,
) -> Result<ServerConfig> {
    let (certs, key) = parse_server_identity(cert_pem, key_pem)?;
    let builder = ServerConfig::builder_with_provider(crypto_provider());
    let builder = if tls13_only {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(|err| ProtoError::InvalidConfig(format!("TLS server versions: {err}")))?;
    let mut cfg = builder
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| ProtoError::InvalidConfig(format!("invalid TLS server cert/key: {err}")))?;
    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

/// Build a `rustls::ServerConfig` from PEM-encoded certificate chain and private key.
pub fn server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig> {
    build_server_config(cert_pem, key_pem, alpn_protocols, false)
}

/// Build a TLS 1.3-only `rustls::ServerConfig` from PEM-encoded certificate chain and private key.
pub fn server_config_tls13(
    cert_pem: &[u8],
    key_pem: &[u8],
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig> {
    build_server_config(cert_pem, key_pem, alpn_protocols, true)
}
