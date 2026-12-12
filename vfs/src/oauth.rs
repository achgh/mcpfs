mod store;

use std::{process::Stdio, time::Duration};

use anyhow::{Context, Result, anyhow, bail, ensure};
use rmcp::service::{ClientInitializeError, ClientLifecycleMode, ClientServiceExt};
use rmcp::transport::{
    AuthClient, AuthorizationManager, AuthorizationRequest, AuthorizationSession,
    StreamableHttpClientTransport,
    streamable_http_client::{StreamableHttpClient, StreamableHttpClientTransportConfig},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use url::Url;

use crate::{
    cache::Cache,
    http::BoundedHttpClient,
    mcp::{Session, TIMEOUT},
};
use store::Store;

async fn handshake(
    client: impl StreamableHttpClient,
    config: &StreamableHttpClientTransportConfig,
    mode: &ClientLifecycleMode,
) -> Result<Session> {
    let transport = StreamableHttpClientTransport::with_client(client, config.clone());
    Ok(timeout(
        TIMEOUT,
        Cache::default().serve_with_lifecycle(transport, mode.clone()),
    )
    .await??)
}

fn challenge(error: anyhow::Error) -> Result<String> {
    error
        .downcast_ref::<ClientInitializeError>()
        .and_then(ClientInitializeError::auth_challenge)
        .filter(|s| {
            s.split_ascii_whitespace()
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("Bearer"))
        })
        .map(str::to_owned)
        .ok_or(error)
}

pub(crate) async fn connect(
    endpoint: Url,
    config: StreamableHttpClientTransportConfig,
    mode: ClientLifecycleMode,
) -> Result<Session> {
    let mut hint = match handshake(BoundedHttpClient::new()?, &config, &mode).await {
        Ok(service) => {
            eprintln!("mcpfs: server accepted the mount without OAuth sign-in");
            return Ok(service);
        }
        Err(error) => challenge(error)?,
    };
    let metadata_url = std::env::var_os("MCPFS_OAUTH_CLIENT_METADATA_URL")
        .map(|value| -> Result<String> {
            let value = value
                .into_string()
                .map_err(|_| anyhow!("client metadata URL must be UTF-8"))?;
            let url = Url::parse(&value).context("invalid MCPFS_OAUTH_CLIENT_METADATA_URL")?;
            ensure!(
                url.scheme() == "https"
                    && url.has_host()
                    && url.path() != "/"
                    && url.fragment().is_none()
                    && url.username().is_empty()
                    && url.password().is_none(),
                "client metadata must have a public HTTPS document URL"
            );
            Ok(value)
        })
        .transpose()?;
    let store = Store::open(&endpoint, metadata_url.as_deref()).await;
    // Re-discover on a second challenge: a rejected cached grant can require different scopes.
    for cached in [true, false] {
        let mut manager = AuthorizationManager::new(endpoint.clone()).await?;
        manager.set_credential_store(store.clone());
        let resolution = manager.resolve_metadata_from_challenge(Some(&hint)).await?;
        ensure!(
            resolution.source.is_discovered(),
            "server did not publish OAuth metadata"
        );
        for url in [
            Some(&resolution.metadata.authorization_endpoint),
            Some(&resolution.metadata.token_endpoint),
            resolution.metadata.registration_endpoint.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            ensure!(
                Url::parse(url)?.scheme() == "https",
                "OAuth server advertised an insecure endpoint"
            );
        }
        let supports_cimd = resolution
            .metadata
            .additional_fields
            .get("client_id_metadata_document_supported")
            .and_then(|v| v.as_bool())
            == Some(true);
        let dynamic_registration = resolution.metadata.registration_endpoint.is_some();
        manager.set_metadata(resolution.metadata);
        let reused = cached && manager.initialize_from_store().await?;
        if !reused {
            let document = metadata_url.as_deref().filter(|_| supports_cimd);
            if document.is_none() && !dynamic_registration {
                if supports_cimd {
                    bail!(
                        "server requires a client identity. Set MCPFS_OAUTH_CLIENT_METADATA_URL to your published mcpfs client metadata document (see README)"
                    );
                }
                bail!(
                    "server metadata advertises neither hosted client metadata nor dynamic registration; a pre-registered client is needed"
                );
            }
            manager = login(manager, &endpoint, document).await?;
        }
        let client = AuthClient::new(BoundedHttpClient::new()?, manager);
        match handshake(client, &config, &mode).await {
            Ok(service) => return Ok(service),
            Err(error) if reused => {
                hint = challenge(error)?;
                eprintln!("mcpfs: saved credentials were rejected, requesting sign-in");
            }
            Err(error) => return Err(error.context("connecting after OAuth sign-in")),
        }
    }
    unreachable!("only a cached credential can cause a second attempt")
}

async fn login(
    manager: AuthorizationManager,
    endpoint: &Url,
    document: Option<&str>,
) -> Result<AuthorizationManager> {
    // Match the exact redirect URI in the public client document.
    let port = if document.is_some() { 48765 } else { 0 };
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| format!("binding OAuth callback on 127.0.0.1 port {port}"))?;
    let redirect = format!("http://{}/callback", listener.local_addr()?);
    let request = AuthorizationRequest::new(&redirect)
        .with_client_name("mcpfs")
        .with_initial_scope_selection();
    let request = match document {
        Some(url) => request.with_client_metadata_url(url),
        None => request,
    };
    let session = AuthorizationSession::new(manager, request)
        .await
        .map_err(|(_, e)| e)
        .context("setting up OAuth public client registration")?;
    let url = Url::parse(session.get_authorization_url())?;
    ensure!(url.scheme() == "https", "expected HTTPS sign-in URL");
    eprintln!(
        "mcpfs: sign in for {} in your browser (on this computer):\n{url}",
        endpoint.origin().ascii_serialization()
    );
    if let Ok(mut child) = tokio::process::Command::new("xdg-open")
        .arg(url.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
    }
    timeout(
        Duration::from_secs(300),
        finish_login(&session, &listener, &url),
    )
    .await
    .context("OAuth sign-in timed out")??;
    Ok(session.auth_manager)
}

async fn finish_login(
    session: &AuthorizationSession,
    listener: &TcpListener,
    url: &Url,
) -> Result<()> {
    let state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .context("missing OAuth state")?
        .1;
    loop {
        let (mut socket, _) = listener.accept().await?;
        let Ok(Ok(target)) = timeout(Duration::from_secs(3), callback_target(&mut socket)).await
        else {
            continue;
        };
        let Some(query) = target.strip_prefix("/callback?") else {
            continue;
        };
        let mut callback = Url::parse(&session.redirect_uri)?;
        callback.set_query(Some(query));
        let mut states = callback.query_pairs().filter(|(k, _)| k == "state");
        if states.next().is_none_or(|(_, value)| value != state) || states.next().is_some() {
            continue;
        }
        let result = if callback.query_pairs().any(|(k, _)| k == "error") {
            Err(anyhow!("OAuth sign-in was declined"))
        } else {
            session
                .handle_callback_url(callback.as_str())
                .await
                .map(|_| ())
                .map_err(Into::into)
        };
        let (status, body) = if result.is_ok() {
            ("200 OK", "Signed in. Return to the terminal.")
        } else {
            ("400 Bad Request", "Sign-in failed. Return to the terminal.")
        };
        let reply = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\r\n{body}"
        );
        let _ = socket.write_all(reply.as_bytes()).await;
        return result;
    }
}

async fn callback_target(socket: &mut TcpStream) -> Result<String> {
    let mut input = BufReader::new(socket.take(16 * 1024));
    let mut line = String::new();
    input.read_line(&mut line).await?;
    let Some(target) = line
        .strip_prefix("GET ")
        .and_then(|s| s.split_once(' '))
        .map(|(s, _)| s.to_owned())
    else {
        bail!("expected GET")
    };
    loop {
        line.clear();
        ensure!(input.read_line(&mut line).await? > 0, "incomplete callback");
        if line == "\r\n" {
            return Ok(target);
        }
    }
}
