//! Optional local TLS origin reached through an operator-approved Unix
//! stream socket. Only the server creates the address header on this hop.
use anyhow::{ensure, Context, Result};
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::time::{timeout, Duration};

pub(crate) struct Site {
    path: PathBuf,
    uid: u32,
    pub legacy_name: Option<String>,
}

fn endpoint(path: &Path) -> Result<u32> {
    let dir = path.parent().context("missing local site directory")?;
    let owner = std::fs::metadata("/proc/self")?.uid();
    let dir_info = dir.metadata().context("local site directory unavailable")?;
    ensure!(
        (dir_info.uid() == 0 || dir_info.uid() == owner) && dir_info.mode() & 0o022 == 0,
        "untrusted site directory"
    );
    let file = path
        .symlink_metadata()
        .context("local site socket unavailable")?;
    ensure!(
        file.file_type().is_socket()
            && (file.uid() == 0 || file.uid() == owner)
            && path.canonicalize()?.as_os_str() == path.as_os_str(),
        "invalid local site socket"
    );
    Ok(file.uid())
}

impl Site {
    pub fn new(raw: &str, names: &[String], test: bool) -> Result<Self> {
        let path = Path::new(raw);
        ensure!(
            path.is_absolute()
                && raw.len() < 108
                && raw.ends_with(".sock")
                && raw
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || b"/-._".contains(&v))
                && path
                    .components()
                    .all(|p| matches!(p, Component::RootDir | Component::Normal(_)))
                && !["/proc", "/sys", "/dev"]
                    .iter()
                    .any(|d| path.starts_with(d))
                && (!test || path.starts_with("/tmp")),
            "invalid Unix TLS destination"
        );
        let uid = endpoint(path)?;
        // An absent name is a distinct, host-authorized legacy mode.
        // Never interpret an empty entry in a mixed list as a wildcard.
        let legacy_name = if names.len() == 1 && names[0].is_empty() {
            let name = std::env::var("XRAY_SERVER_LEGACY_CERT_NAME")
                .context("missing legacy certificate name")?;
            ensure!(
                name.contains('.')
                    && name
                        .bytes()
                        .all(|v| v.is_ascii_alphanumeric() || b".-".contains(&v))
                    && matches!(
                        rustls::pki_types::ServerName::try_from(name.as_str()),
                        Ok(rustls::pki_types::ServerName::DnsName(_))
                    ),
                "invalid legacy certificate name"
            );
            Some(name)
        } else {
            None
        };
        Ok(Self {
            path: path.to_owned(),
            uid,
            legacy_name,
        })
    }

    pub async fn connect(&self, peer: SocketAddr, local: SocketAddr) -> Result<UnixStream> {
        let source = peer.ip().to_canonical();
        let dest = local.ip().to_canonical();
        ensure!(
            source.is_ipv4() == dest.is_ipv4(),
            "PROXY address family mismatch"
        );
        let family = if source.is_ipv4() { "TCP4" } else { "TCP6" };
        let header = format!(
            "PROXY {family} {source} {dest} {} {}\r\n",
            peer.port(),
            local.port()
        );
        let path = self.path.clone();
        let uid = self.uid;
        timeout(Duration::from_secs(3), async move {
            let check = path.clone();
            ensure!(
                tokio::task::spawn_blocking(move || endpoint(&check)).await?? == uid,
                "local TLS peer ownership changed"
            );
            let mut socket = UnixStream::connect(&path).await?;
            ensure!(
                socket.peer_cred()?.uid() == uid,
                "unexpected Unix socket peer"
            );
            socket.write_all(header.as_bytes()).await?;
            Ok(socket)
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn local_service_must_be_a_trusted_socket_and_receives_one_header() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("site.sock");
        let names = ["web.example".to_owned()];
        let make = |p: &Path| Site::new(p.to_str().unwrap(), &names, true);
        assert!(make(&path).is_err());
        let listener = UnixListener::bind(&path).unwrap();
        let site = make(&path).unwrap();
        let alias = dir.path().join("link.sock");
        symlink(&path, &alias).unwrap();
        assert!(make(&alias).is_err());
        for (src, dst, header) in [
            (
                "192.0.2.3:1234",
                "192.0.2.4:443",
                "PROXY TCP4 192.0.2.3 192.0.2.4 1234 443\r\n",
            ),
            (
                "[2001:db8::1]:4321",
                "[2001:db8::2]:8443",
                "PROXY TCP6 2001:db8::1 2001:db8::2 4321 8443\r\n",
            ),
        ] {
            let socket = site
                .connect(src.parse().unwrap(), dst.parse().unwrap())
                .await
                .unwrap();
            let (mut accepted, _) = listener.accept().await.unwrap();
            drop(socket);
            let mut data = String::new();
            accepted.read_to_string(&mut data).await.unwrap();
            assert_eq!(data, header);
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(make(&path).is_err());
        assert!(site
            .connect(
                "192.0.2.1:12".parse().unwrap(),
                "192.0.2.2:443".parse().unwrap()
            )
            .await
            .is_err());
    }
}
