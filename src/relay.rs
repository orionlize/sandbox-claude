use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::net::{TcpListener, UnixStream};

/// Internal sandbox entrypoint (`sandbox-claude __sandbox-exec`).
/// Runs INSIDE the Linux `bwrap --unshare-net` namespace:
/// 1. Starts a lightweight loopback TCP -> host Unix Socket relay (zero external `socat` needed).
/// 2. Injects `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` pointing to the relay.
/// 3. Spawns the target command (`claude` or shell) inheriting full TTY and returns its exit code.
pub async fn run_internal_sandbox_exec(
    sock: Option<&Path>,
    target: &Path,
    proxy_token: Option<&str>,
    args: &[String],
) -> Result<i32> {
    let mut http_proxy_url: Option<String> = None;
    let mut socks_proxy_url: Option<String> = None;
    let mut relay_task = None;

    if let Some(sock_path) = sock {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("failed to bind internal sandbox loopback relay")?;
        let port = listener.local_addr()?.port();
        let sock_owned: PathBuf = sock_path.to_path_buf();

        let (h_url, s_url) = match proxy_token {
            Some(tok) => (
                format!("http://gate:{}@127.0.0.1:{}", tok, port),
                format!("socks5h://gate:{}@127.0.0.1:{}", tok, port),
            ),
            None => (
                format!("http://127.0.0.1:{}", port),
                format!("socks5h://127.0.0.1:{}", port),
            ),
        };
        http_proxy_url = Some(h_url);
        socks_proxy_url = Some(s_url);

        relay_task = Some(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((mut tcp, _)) => {
                        let _ = tcp.set_nodelay(true);
                        let p = sock_owned.clone();
                        tokio::spawn(async move {
                            if let Ok(mut unix) = UnixStream::connect(&p).await {
                                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                            }
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        }));
    }

    let mut cmd = tokio::process::Command::new(target);
    cmd.args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    if let Some(url) = &http_proxy_url {
        cmd.env("HTTP_PROXY", url)
            .env("HTTPS_PROXY", url)
            .env("http_proxy", url)
            .env("https_proxy", url)
            .env("NO_PROXY", "localhost,127.0.0.1")
            .env("no_proxy", "localhost,127.0.0.1");
    }
    if let Some(s_url) = &socks_proxy_url {
        cmd.env("ALL_PROXY", s_url).env("all_proxy", s_url);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to launch sandboxed target {}", target.display()))?;

    let status = child.wait().await?;

    if let Some(t) = relay_task {
        t.abort();
    }

    Ok(status.code().unwrap_or(1))
}
