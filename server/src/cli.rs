use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{client::conn::http1, Request};
use hyper_util::rt::TokioIo;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::UnixStream;

const LIMIT: usize = 64 * 1024 * 1024;

pub struct Options {
    pub source: String,
    pub check: bool,
    pub loopback: bool,
    pub dirs: Vec<PathBuf>,
}

pub fn arguments(args: impl IntoIterator<Item = String>) -> Result<Option<Options>> {
    let mut args = args.into_iter().peekable();
    if args.peek().is_some_and(|s| s == "limits") {
        args.next();
        ensure!(args.next().is_none(), "limits takes no arguments");
        crate::runtime::report_limits()?;
        return Ok(None);
    }
    if args.peek().is_some_and(|s| s == "platform") {
        args.next();
        ensure!(args.next().is_none(), "platform takes no arguments");
        println!("{}", crate::linux::platform()?);
        return Ok(None);
    }
    let mut source = None;
    let mut dirs = Vec::new();
    let (mut check, mut loopback) = (false, false);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "version" | "-version" | "--version" => {
                println!(
                    "Xray-Rust-Server {} (xray-rust {})",
                    env!("CARGO_PKG_VERSION"),
                    xray_config::version()
                );
                return Ok(None);
            }
            "--help" | "-h" | "help" => {
                println!("xray-rust-server [run] [-test] -config <FILE|stdin:> [-format json] [--geodata-dir DIR]");
                println!("xray-rust-server platform");
                println!("xray-rust-server limits");
                return Ok(None);
            }
            "run" => {}
            "-test" | "--test" => check = true,
            "--test-loopback" => loopback = true,
            "-c" | "-config" | "--config" => {
                ensure!(source.is_none(), "only a single -config is supported");
                source = Some(args.next().context("missing config source")?);
            }
            "-format" | "--format" => {
                ensure!(args.next().as_deref() == Some("json"), "expected JSON")
            }
            "--geodata-dir" => dirs.push(PathBuf::from(
                args.next().context("missing geodata directory")?,
            )),
            _ => bail!("unrecognized argument, use --help"),
        }
    }
    let source = source.context("missing -config")?;
    ensure!(
        !loopback || !source.starts_with('@'),
        "test mode unavailable under node management"
    );
    for key in ["XRAY_LOCATION_ASSET", "xray.location.asset"] {
        if let Some(p) = std::env::var_os(key) {
            dirs.push(PathBuf::from(p));
        }
    }
    if let Some(dir) = std::path::Path::new(&source).parent() {
        dirs.push(dir.to_owned())
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dirs.push(dir.to_owned())
        }
    }
    dirs.push("/usr/local/share/xray".into());
    dirs.push("/usr/share/xray".into());
    Ok(Some(Options {
        source,
        check,
        loopback,
        dirs,
    }))
}

fn read_local(reader: impl Read) -> Result<String> {
    let mut bytes = Vec::new();
    reader.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= LIMIT, "configuration too large");
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("configuration must be UTF-8"))
}

pub async fn read(source: &str) -> Result<String> {
    match source {
        "-" | "stdin:" => read_local(std::io::stdin().lock()),
        s if s.starts_with('@') => tokio::time::timeout(Duration::from_secs(12), from_node(s))
            .await
            .context("node configuration request timed out")?
            .map_err(|_| anyhow::anyhow!("cannot obtain configuration on internal node socket")),
        file => read_local(std::fs::File::open(file).context("open configuration")?),
    }
}

pub(crate) async fn node_stream(path: &str) -> Result<UnixStream> {
    let socket = UnixStream::connect(format!("\0{path}")).await?;
    let uid = socket.peer_cred()?.uid();
    ensure!(
        uid == 0 || uid == std::fs::metadata("/proc/self")?.uid(),
        "unexpected node UID"
    );
    Ok(socket)
}

// Abstract Unix sockets are local to the network namespace. A node-supplied
// URI must never be treated as an HTTP URL, followed as a redirect or logged.
async fn from_node(source: &str) -> Result<String> {
    let (path, uri) = source[1..].split_once(':').context("socket endpoint")?;
    ensure!(
        !path.is_empty() && path.len() <= 107 && !path.contains('\0'),
        "invalid socket name"
    );
    let token = uri
        .strip_prefix("/internal/get-config?token=")
        .context("config path")?;
    ensure!(
        !token.is_empty()
            && token.len() <= 256
            && token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-'),
        "bad token syntax"
    );
    let io = TokioIo::new(node_stream(path).await?);
    let (mut sender, connection) = http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let r = Request::get(uri)
        .header("host", "localhost")
        .header("connection", "close")
        .body(Empty::<Bytes>::new())?;
    let result = sender.send_request(r).await?;
    ensure!(
        result.status().is_success(),
        "node rejected configuration request"
    );
    let body = Limited::new(result.into_body(), LIMIT)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("invalid config response"))?
        .to_bytes();
    Ok(std::str::from_utf8(&body)?.into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejects_conflicts_and_management_test_mode() {
        for args in [
            vec!["-c", "a", "-config", "b"],
            vec![
                "--test-loopback",
                "-config",
                "@x:/internal/get-config?token=redacted",
            ],
            vec!["-config", "a", "-format", "yaml"],
        ] {
            assert!(super::arguments(args.into_iter().map(String::from)).is_err());
        }
    }
    #[tokio::test]
    async fn redacts_transport_errors() {
        let err = super::read("@nonexistent:/internal/get-config?token=do-not-log-this")
            .await
            .unwrap_err();
        assert!(!format!("{err:#}").contains("do-not-log-this"));
    }
}
