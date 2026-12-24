//! Transport configuration. rustls and shoes own the record protocols.
use crate::config::{Reality, Stream, Tls};
use crate::wire_io::{read_first, Carrier, Record};
use anyhow::{ensure, Context, Result};
use arc_swap::ArcSwap;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    server::Acceptor,
    ServerConfig, ServerConnection,
};
use shoes_reality::{Address, NetLocation, RealityServerConfig, RealityServerConnection};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

pub enum Security {
    Tls(ArcSwap<ServerConfig>),
    Reality {
        template: RealityServerConfig,
        names: Vec<String>,
        target: SocketAddr,
    },
}

pub enum Accepted {
    Secure(Carrier),
    Legacy {
        socket: TcpStream,
        target: SocketAddr,
        prefix: Vec<u8>,
    },
}

fn load_tls(cfg: &Tls) -> Result<Arc<ServerConfig>> {
    ensure!(
        cfg.certificates.len() == 1,
        "one certificate chain required per TLS listener"
    );
    let pair = &cfg.certificates[0];
    ensure!(
        matches!(pair.usage.as_str(), "" | "encipherment"),
        "unsupported certificate usage"
    );
    ensure!(
        !cfg.reject_unknown_sni,
        "rejectUnknownSni requires explicit SNI dispatch"
    );
    let chain = CertificateDer::pem_file_iter(&pair.certificate_file)
        .context("open TLS certificate")?
        .collect::<Result<Vec<_>, _>>()
        .context("read certificate chain")?;
    let key = PrivateKeyDer::from_pem_file(&pair.key_file)
        .map_err(|_| anyhow::anyhow!("read TLS private key"))?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !cfg.cipher_suites.is_empty() {
        let mut suites = Vec::new();
        for token in cfg.cipher_suites.split(':') {
            let suite = provider
                .cipher_suites
                .iter()
                .find(|s| {
                    let name = format!("{:?}", s.suite()).replace("TLS13_", "TLS_");
                    name == token
                        || name.strip_suffix("_SHA256") == Some(token) && token.contains("CHACHA20")
                })
                .context("unsupported TLS cipher suite")?;
            if !suites.contains(suite) {
                suites.push(*suite)
            }
        }
        provider.cipher_suites = suites;
    }
    let versions = match (cfg.min_version.as_str(), cfg.max_version.as_str()) {
        ("" | "1.2", "" | "1.3") => rustls::DEFAULT_VERSIONS,
        ("1.3", "" | "1.3") => &[&rustls::version::TLS13],
        ("" | "1.2", "1.2") => &[&rustls::version::TLS12],
        _ => anyhow::bail!("unsupported TLS version range"),
    };
    let mut tls = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|_| anyhow::anyhow!("invalid certificate chain or key mismatch"))?;
    for alpn in &cfg.alpn {
        ensure!(
            !alpn.is_empty() && alpn.len() <= 255 && alpn.is_ascii(),
            "invalid ALPN"
        );
        tls.alpn_protocols.push(alpn.as_bytes().to_vec());
    }
    Ok(Arc::new(tls))
}

fn load_reality(cfg: &Reality) -> Result<Security> {
    ensure!(
        !cfg.server_names.is_empty()
            && cfg
                .server_names
                .iter()
                .all(|s| matches!(ServerName::try_from(s.as_str()), Ok(ServerName::DnsName(_)))),
        "explicit REALITY DNS names required"
    );
    let private_key = shoes_reality::decode_private_key(&cfg.private_key)
        .map_err(|_| anyhow::anyhow!("invalid REALITY key"))?;
    ensure!(private_key != [0; 32], "empty REALITY key");
    let mut short_ids = Vec::new();
    for sid in &cfg.short_ids {
        ensure!(
            !sid.is_empty()
                && sid.len().is_multiple_of(2)
                && sid.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid short ID"
        );
        short_ids.push(
            shoes_reality::decode_short_id(sid).map_err(|_| anyhow::anyhow!("invalid short ID"))?,
        );
    }
    ensure!(!short_ids.is_empty(), "no REALITY short IDs");
    let template = RealityServerConfig {
        private_key,
        short_ids,
        dest: NetLocation::new(
            Address::Hostname(cfg.server_names[0].clone()),
            cfg.target.port(),
        ),
        max_time_diff: (cfg.max_time_diff > 0).then_some(cfg.max_time_diff),
        min_client_version: None,
        max_client_version: None,
        cipher_suites: vec![],
    };
    Ok(Security::Reality {
        template,
        names: cfg.server_names.clone(),
        target: cfg.target,
    })
}

fn hello_name(bytes: &[u8]) -> Option<String> {
    // Require a well-formed ClientHello before handing it to the record library.
    let mut acceptor = Acceptor::default();
    let mut src = bytes;
    while !src.is_empty() {
        if acceptor.read_tls(&mut src).ok()? == 0 {
            return None;
        }
        if let Some(hello) = acceptor.accept().ok()? {
            return hello.client_hello().server_name().map(str::to_owned);
        }
    }
    None
}

impl Security {
    pub fn from_stream(stream: &Stream) -> Result<Self> {
        if let Some(tls) = &stream.tls_settings {
            return Ok(Self::Tls(ArcSwap::from(load_tls(tls)?)));
        }
        load_reality(
            stream
                .reality_settings
                .as_ref()
                .context("missing REALITY")?,
        )
    }
    pub fn reload(&self, settings: &Stream) -> Result<()> {
        if let (Self::Tls(active), Some(cfg)) = (self, &settings.tls_settings) {
            // A failed renewal must never evict a working key pair.
            active.store(load_tls(cfg)?);
        }
        Ok(())
    }
    pub async fn accept(&self, mut socket: TcpStream) -> Result<Accepted> {
        let record = match self {
            Self::Tls(cfg) => Record::Tls(Box::new(ServerConnection::new(cfg.load_full())?)),
            Self::Reality {
                template,
                names,
                target,
            } => {
                let prefix = read_first(&mut socket).await?;
                let auth = hello_name(&prefix).and_then(|host| {
                    if !names.iter().any(|name| name.eq_ignore_ascii_case(&host)) {
                        return None;
                    }
                    let mut cfg = template.clone();
                    cfg.dest = NetLocation::new(Address::Hostname(host), target.port());
                    let mut conn = RealityServerConnection::new(cfg).ok()?;
                    conn.validate_client_hello(&prefix).ok()?;
                    Some(conn)
                });
                let Some(mut conn) = auth else {
                    return Ok(Accepted::Legacy {
                        socket,
                        target: *target,
                        prefix,
                    });
                };
                conn.build_server_response(Vec::new())?;
                Record::Reality(Box::new(conn))
            }
        };
        Ok(Accepted::Secure(Carrier::handshake(socket, record).await?))
    }
}
