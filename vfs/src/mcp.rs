use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rmcp::ClientHandler;
use rmcp::model::{
    CallToolRequest, CallToolRequestParams, ClientRequest, ContentBlock, CustomRequest,
    ListResourcesRequest, ListToolsRequest, PaginatedRequestParams, ProtocolVersion,
    ReadResourceRequest, ReadResourceRequestParams, ReadResourceResult, ResourceContents,
    ResourceUpdatedNotificationParam, ServerNotification, ServerResult, SubscribeRequestParams,
    SubscriptionFilter, UnsubscribeRequestParams,
};
use rmcp::service::{
    ClientLifecycleMode, ClientServiceExt, NotificationContext, Peer, PeerRequestOptions,
    RoleClient, RunningService, ServiceError, Subscription,
};
use rmcp::transport::{
    StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

use crate::cache::{self, Cache, Data, FetchTime, ReadInterests};
use crate::catalog_budget::CatalogBudget;
use crate::catalog_result::{LIST_SKILLS, RAW_CATALOG, READ_DIRECTORY};
use crate::stdio::StdioTransport;
use crate::tree::{
    DESCRIPTION, Entry, FRONTMATTER, Kind, MIME, NAME, Paths, Resource, Tree, add_resource,
    add_skill_file, component, uri_path,
};
use crate::{ToolOutput, ToolStatus};

const SKILLS: &str = "io.modelcontextprotocol/skills";
const WATCH_DEBOUNCE: Duration = Duration::from_millis(250);
const WATCH_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_MIME_XATTR_BYTES: usize = 64 * 1024;
pub(crate) const TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) type Client = Peer<RoleClient>;
pub(crate) type Session = RunningService<RoleClient, Cache>;

impl ClientHandler for Cache {
    async fn on_resource_updated(
        &self,
        update: ResourceUpdatedNotificationParam,
        _: NotificationContext<RoleClient>,
    ) {
        self.invalidate(&update.uri);
    }

    async fn on_resource_list_changed(&self, _: NotificationContext<RoleClient>) {
        self.clear();
    }
}

/// Follow resource changes without walking the catalog or delaying file reads.
pub(crate) fn watch_resources(service: &Session) {
    let client = service.peer();
    let Some(info) = client.peer_info() else {
        return;
    };
    let Some(resources) = &info.capabilities.resources else {
        return;
    };
    let client = client.clone();
    let cache = service.service().clone();
    if info.protocol_version == ProtocolVersion::V_2026_07_28 {
        if resources.list_changed == Some(true) {
            let (keepalive, stop) = oneshot::channel();
            let client = client.clone();
            let cache = cache.clone();
            tokio::spawn(async move {
                let _keepalive = keepalive;
                watch_stream(client, cache, None, stop).await;
            });
        }
        if resources.subscribe == Some(true) {
            let reads = cache.track_reads();
            tokio::spawn(watch_modern(client, cache, reads));
        }
    } else if resources.subscribe == Some(true) {
        let reads = cache.track_reads();
        tokio::spawn(watch_legacy(client, cache, reads));
    }
}

async fn recent_reads(client: &Client, reads: &mut ReadInterests) -> Option<VecDeque<Arc<str>>> {
    tokio::select! {
        changed = reads.changed() => {
            changed.ok()?;
            // Coalesce scans and bursts before opening or retiring subscriptions.
            sleep(WATCH_DEBOUNCE).await;
        }
        _ = sleep(cache::TTL) => {}
    }
    (!client.is_transport_closed()).then(|| reads.borrow_and_update().clone())
}

async fn watch_modern(client: Client, cache: Cache, mut reads: ReadInterests) {
    // One stream per hot URI lets other streams continue through a rotation.
    let mut active = HashMap::<Arc<str>, (oneshot::Sender<()>, JoinHandle<bool>)>::new();
    while let Some(wanted) = recent_reads(&client, &mut reads).await {
        let retired: Vec<_> = active
            .keys()
            .filter(|uri| !wanted.contains(uri))
            .cloned()
            .collect();
        for uri in retired {
            let (stop, task) = active.remove(&uri).unwrap();
            let _ = stop.send(());
            if !matches!(task.await, Ok(true)) {
                // The peer may still hold the old subscription. Stop admitting
                // new streams rather than letting its active set grow.
                return;
            }
        }
        for uri in wanted.into_iter().rev() {
            active.entry(uri.clone()).or_insert_with(|| {
                let (stop, stopped) = oneshot::channel();
                let task = tokio::spawn(watch_stream(
                    client.clone(),
                    cache.clone(),
                    Some(uri),
                    stopped,
                ));
                (stop, task)
            });
        }
    }
}

async fn cancel_watch(subscription: &mut Subscription) -> bool {
    matches!(
        timeout(WATCH_TIMEOUT, subscription.cancel()).await,
        Ok(Ok(()))
    )
}

async fn watch_stream(
    client: Client,
    cache: Cache,
    uri: Option<Arc<str>>,
    mut stop: oneshot::Receiver<()>,
) -> bool {
    let mut filter = SubscriptionFilter::new();
    if let Some(uri) = &uri {
        filter.resource_subscriptions = Some(vec![uri.to_string()]);
    } else {
        filter.resources_list_changed = Some(true);
    }
    let refresh = || match &uri {
        Some(uri) => cache.invalidate(uri),
        None => cache.clear(),
    };
    while !client.is_transport_closed() {
        match timeout(WATCH_TIMEOUT, client.listen(filter.clone())).await {
            Ok(Ok(mut subscription)) => {
                let acknowledged = subscription.acknowledged();
                let accepted = if uri.is_some() {
                    acknowledged
                        .resource_subscriptions
                        .as_ref()
                        .is_some_and(|uris| !uris.is_empty())
                } else {
                    acknowledged.resources_list_changed == Some(true)
                };
                if accepted {
                    // Invalidate reads that may have missed a notification during setup.
                    refresh();
                    let stopped = loop {
                        tokio::select! {
                            _ = &mut stop => break true,
                            event = subscription.next() => match event {
                                Ok(Some(ServerNotification::ResourceUpdatedNotification(update))) => {
                                    cache.invalidate(&update.params.uri);
                                }
                                Ok(Some(ServerNotification::ResourceListChangedNotification(_))) => {
                                    cache.clear();
                                }
                                Ok(Some(_)) => {}
                                Ok(None) => break false,
                                Err(error) => {
                                    eprintln!("mcpfs: resource subscription: {error:#}");
                                    break false;
                                }
                            }
                        }
                    };
                    if stopped {
                        let cancelled = cancel_watch(&mut subscription).await;
                        refresh();
                        return cancelled;
                    }
                    refresh();
                } else if !cancel_watch(&mut subscription).await {
                    return false;
                }
            }
            Ok(Err(error)) => eprintln!("mcpfs: resource subscription: {error:#}"),
            Err(error) => {
                eprintln!("mcpfs: resource subscription: {error:#}");
                return false;
            }
        }
        tokio::select! {
            _ = &mut stop => return true,
            _ = sleep(cache::TTL) => {}
        }
    }
    true
}

#[allow(deprecated)]
async fn watch_legacy(client: Client, cache: Cache, mut reads: ReadInterests) {
    use rmcp::model::{SubscribeRequest, UnsubscribeRequest};

    let mut active = HashSet::<Arc<str>>::new();
    let mut retry_at = HashMap::<Arc<str>, Instant>::new();
    while let Some(wanted) = recent_reads(&client, &mut reads).await {
        retry_at.retain(|uri, _| wanted.contains(uri));
        let retired: Vec<_> = active
            .iter()
            .filter(|uri| !wanted.contains(uri))
            .cloned()
            .collect();
        for uri in retired {
            let unsubscribe =
                UnsubscribeRequest::new(UnsubscribeRequestParams::new(uri.to_string()));
            let result = request(
                &client,
                ClientRequest::UnsubscribeRequest(unsubscribe),
                WATCH_TIMEOUT,
            )
            .await;
            cache.invalidate(&uri);
            if !matches!(result, Ok(ServerResult::EmptyResult(_))) {
                // Don't reuse a slot unless the server released it.
                eprintln!("mcpfs: resource unsubscribe failed: {result:?}");
                return;
            }
            active.remove(&uri);
        }
        for uri in wanted.into_iter().rev() {
            if active.contains(&uri) || retry_at.get(&uri).is_some_and(|at| *at > Instant::now()) {
                continue;
            }
            let subscribe = SubscribeRequest::new(SubscribeRequestParams::new(uri.to_string()));
            match request(
                &client,
                ClientRequest::SubscribeRequest(subscribe),
                WATCH_TIMEOUT,
            )
            .await
            {
                Ok(ServerResult::EmptyResult(_)) => {
                    cache.invalidate(&uri);
                    active.insert(uri);
                }
                Err(error @ ServiceError::Timeout { .. }) => {
                    // A timed-out request may have succeeded on the peer.
                    eprintln!("mcpfs: resource subscription: {error:#}");
                    return;
                }
                result => {
                    let error = result.err().unwrap_or(ServiceError::UnexpectedResponse);
                    eprintln!("mcpfs: resource subscription: {error:#}");
                    retry_at.insert(uri, Instant::now() + cache::TTL);
                }
            }
        }
    }
}

/// Connect to a URI or an explicitly supplied local stdio command.
pub(crate) async fn connect(
    uri: &str,
    command: &[OsString],
    bearer_token: Option<&str>,
    token_envs: &[String],
    oauth: bool,
) -> Result<Session> {
    let cache = Cache::default();
    let mode = ClientLifecycleMode::Auto {
        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
        legacy_version: Some(ProtocolVersion::V_2025_11_25),
    };
    if uri == "stdio://" {
        let (exe, args) = command
            .split_first()
            .context("stdio:// requires -- PROGRAM [ARGS...]")?;
        let mut cmd = tokio::process::Command::new(exe);
        // A sibling's startup failure can drop the handshake future.
        cmd.args(args)
            .env_remove("MCPFS_BEARER_TOKEN")
            .kill_on_drop(true);
        for name in token_envs {
            cmd.env_remove(name);
        }
        let transport = StdioTransport::spawn(cmd)?;
        return Ok(timeout(TIMEOUT, cache.serve_with_lifecycle(transport, mode)).await??);
    }
    ensure!(command.is_empty(), "-- PROGRAM is only valid for stdio://");
    let endpoint = url::Url::parse(uri).context("invalid server URI")?;
    ensure!(
        matches!(endpoint.scheme(), "http" | "https"),
        "expected an http(s) endpoint or stdio://"
    );
    let mut config = StreamableHttpClientTransportConfig::with_uri(uri.to_owned());
    if let Some(token) = bearer_token {
        config = config.auth_header(token);
    }
    // A lost response must never cause this client to replay a side-effecting tool call.
    config.reinit_on_expired_session = false;
    if oauth {
        return crate::oauth::connect(endpoint, config, mode).await;
    }
    let transport =
        StreamableHttpClientTransport::with_client(crate::http::BoundedHttpClient::new()?, config);
    Ok(timeout(TIMEOUT, cache.serve_with_lifecycle(transport, mode)).await??)
}

async fn list(
    client: &Client,
    method: &str,
    field: &str,
    directory: Option<&str>,
    budget: &CatalogBudget,
) -> Result<Vec<Value>> {
    let mut entries = Vec::new();
    let mut cursor = None;
    let mut seen = HashSet::new();
    loop {
        let first = cursor.is_none();
        let params = PaginatedRequestParams::default().with_cursor(cursor.take());
        let mut page = match method {
            "resources/list" => match client
                .send_request(ClientRequest::ListResourcesRequest(
                    ListResourcesRequest::with_param(params),
                ))
                .await
            {
                // Some template-only servers implement resources/read without an enumerable list.
                Err(rmcp::service::ServiceError::McpError(e))
                    if first && e.code == rmcp::model::ErrorCode::METHOD_NOT_FOUND =>
                {
                    return Ok(entries);
                }
                result => serde_json::to_value(result?)?,
            },
            "tools/list" => {
                // Discovery takes one snapshot, so the SDK's list cache would
                // only keep a second copy of each page until its TTL expires.
                let request = ClientRequest::ListToolsRequest(ListToolsRequest::with_param(params));
                let ServerResult::ListToolsResult(result) = client.send_request(request).await?
                else {
                    bail!("expected a tools/list result")
                };
                serde_json::to_value(result)?
            }
            _ => {
                let mut params = serde_json::to_value(params)?;
                if let Some(uri) = directory {
                    params["uri"] = json!(uri);
                }
                let req = CustomRequest::new(method, Some(params));
                let ServerResult::CustomResult(mut result) = client
                    .send_request(ClientRequest::CustomRequest(req))
                    .await?
                else {
                    bail!("expected a {method} result");
                };
                result
                    .0
                    .get_mut(RAW_CATALOG)
                    .map(Value::take)
                    .context("missing catalog result")?
            }
        };
        let Some(Value::Array(mut batch)) = page.get_mut(field).map(Value::take) else {
            bail!("{method} omitted {field}");
        };
        ensure!(
            entries.len().saturating_add(batch.len()) <= 100_000,
            "{method} exceeds 100,000 entries"
        );
        let next = match page.get_mut("nextCursor").map(Value::take) {
            Some(Value::String(cursor)) => Some(cursor),
            _ => None,
        };
        budget
            .charge_page(&batch, next.as_ref())
            .with_context(|| format!("admitting {method} page"))?;
        entries.append(&mut batch);
        let Some(next) = next else {
            return Ok(entries);
        };
        ensure!(
            seen.len() < 4096 && seen.insert(next.clone()),
            "invalid pagination in {method}"
        );
        cursor = Some(next);
    }
}

fn catalog_resource<'a>(paths: &'a Paths, uri: &str) -> Option<&'a Entry> {
    let mut path = vec!["resources".into()];
    path.extend(uri_path(uri));
    paths.get(&path)
}

struct SkillFile<'a> {
    descriptor: &'a Value,
    integrity: Option<(&'a str, u64)>,
    frontmatter: Option<&'a Value>,
    dynamic: bool,
}

#[derive(Default)]
struct SkillManifests<'a> {
    files: HashMap<&'a str, SkillFile<'a>>,
    dynamic_roots: Vec<&'a str>,
}

impl<'a> SkillManifests<'a> {
    // Borrow the decoded catalog until projection. No URI, digest, or metadata
    // payload is copied while validating repeated declarations.
    fn register(
        &mut self,
        uri: &'a str,
        descriptor: &'a Value,
        integrity: Option<(&'a str, u64)>,
        budget: &CatalogBudget,
    ) -> Result<&mut SkillFile<'a>> {
        match self.files.entry(uri) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                budget.charge(2 * size_of::<(&str, SkillFile)>())?;
                Ok(slot.insert(SkillFile {
                    descriptor,
                    integrity,
                    frontmatter: None,
                    dynamic: false,
                }))
            }
            std::collections::hash_map::Entry::Occupied(slot) => {
                let file = slot.into_mut();
                if let Some(integrity) = integrity {
                    ensure!(
                        file.integrity.is_none_or(|previous| previous == integrity),
                        "conflicting skill manifests for {uri}"
                    );
                    if file.integrity.is_none() {
                        file.descriptor = descriptor;
                        file.integrity = Some(integrity);
                    }
                }
                Ok(file)
            }
        }
    }

    fn collect(skills: &'a [Value], budget: &CatalogBudget) -> Result<Self> {
        let mut result = Self::default();
        for skill in skills {
            let uri = skill["uri"].as_str().context("skill missing entry URI")?;
            let root = uri
                .strip_suffix("/SKILL.md")
                .context("skill entry must end in /SKILL.md")?;
            ensure!(
                root.contains(':') && !root.ends_with('/'),
                "invalid skill URI"
            );
            match skill.get("resources") {
                Some(Value::Array(files)) => {
                    let mut has_entry = false;
                    // Slicing the validated entry URI keeps its trailing slash
                    // in the prefix and distinguishes sibling skills.
                    let prefix = &uri[..root.len() + 1];
                    for file in files {
                        let file_uri = file["uri"]
                            .as_str()
                            .context("skill manifest missing file URI")?;
                        ensure!(file_uri.starts_with(prefix), "skill file outside {root}");
                        let digest = file["digest"].as_str().context("missing sha256 digest")?;
                        let hash = digest
                            .strip_prefix("sha256:")
                            .context("missing sha256 digest")?;
                        let size = file["size"].as_u64().context("missing skill file size")?;
                        ensure!(
                            hash.len() == 64
                                && hash
                                    .bytes()
                                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
                            "invalid skill digest"
                        );
                        result.register(file_uri, file, Some((digest, size)), budget)?;
                        has_entry |= file_uri == uri;
                    }
                    ensure!(has_entry, "skill manifest omits {uri}");
                }
                Some(Value::String(mode)) if mode == "dynamic" => {
                    let file = result.register(uri, &Value::Null, None, budget)?;
                    if !file.dynamic {
                        file.dynamic = true;
                        budget.charge(2 * size_of::<&str>())?;
                        result.dynamic_roots.push(root);
                    }
                }
                _ => bail!("invalid skill file manifest for {uri}"),
            }
            // Only the skill declaring this entry supplies its frontmatter.
            result.files.get_mut(uri).unwrap().frontmatter = Some(&skill["frontmatter"]);
        }
        Ok(result)
    }
}

fn project_skill_file(
    paths: &mut Paths,
    uri: &str,
    file: SkillFile<'_>,
    directory_entry: Option<Entry>,
) -> Result<()> {
    let catalog_entry = catalog_resource(paths, uri);
    let mut entry = match (directory_entry, catalog_entry) {
        (Some(mut listed), Some(existing)) => {
            for (key, bytes) in &existing.attrs {
                listed.attrs.entry(key).or_insert_with(|| bytes.clone());
            }
            listed
        }
        (Some(listed), None) => listed,
        (None, Some(existing)) => existing.clone(),
        (None, None) => Entry::resource(uri, file.descriptor),
    };
    // Directory listings and resource catalogs may omit the file's advertised
    // display metadata. A supporting declaration can supply the missing fields.
    for (field, attr) in [
        ("name", NAME),
        ("description", DESCRIPTION),
        ("mimeType", MIME),
    ] {
        if let Some(text) = file.descriptor[field].as_str() {
            entry
                .attrs
                .entry(attr)
                .or_insert_with(|| text.as_bytes().to_vec());
        }
    }
    if let Some((digest, size)) = file.integrity {
        entry
            .attrs
            .insert("user.mcp.digest", digest.as_bytes().to_vec());
        entry.size = size;
    }
    entry.kind = Kind::Resource(Resource {
        uri: uri.into(),
        digest: file.integrity.map(|(digest, _)| digest.to_owned()),
        expected_size: file.integrity.map(|(_, size)| size),
    });
    if let Some(frontmatter) = file.frontmatter {
        entry.attrs.insert(MIME, b"text/markdown".to_vec());
        entry
            .attrs
            .insert(FRONTMATTER, paths.json_bytes(frontmatter)?);
    }
    add_skill_file(paths, uri, entry)
}

async fn add_skills(
    client: &Client,
    paths: &mut Paths,
    skills: &[Value],
    directory_read: bool,
) -> Result<()> {
    let SkillManifests {
        mut files,
        dynamic_roots,
    } = SkillManifests::collect(skills, &paths.bytes)?;
    if directory_read {
        let mut listed = HashSet::new();
        for root in dynamic_roots {
            read_skill_tree(client, paths, root, &mut listed, &mut files).await?;
        }
    }
    for (uri, file) in files {
        project_skill_file(paths, uri, file, None)?;
    }
    Ok(())
}

async fn read_skill_tree(
    client: &Client,
    paths: &mut Paths,
    root: &str,
    listed: &mut HashSet<String>,
    manifests: &mut HashMap<&str, SkillFile<'_>>,
) -> Result<()> {
    const CONCURRENT_DIRECTORIES: usize = 8;
    let uri_storage = |uri: &str| size_of::<String>().saturating_add(uri.len());
    paths.bytes.charge(uri_storage(root).saturating_mul(2))?;
    let mut dirs = vec![root.to_owned()];
    let mut seen = HashSet::from([root.to_owned()]);
    while !dirs.is_empty() {
        let mut pending = tokio::task::JoinSet::new();
        while pending.len() < CONCURRENT_DIRECTORIES
            && let Some(dir) = dirs.pop()
        {
            // Overlapping dynamic roots may reach the same directory. Its
            // children and their manifests should be projected only once.
            if listed.contains(&dir) {
                continue;
            }
            paths.bytes.charge(uri_storage(&dir))?;
            listed.insert(dir.clone());
            let order = pending.len();
            let client = client.clone();
            let budget = paths.bytes.clone();
            pending.spawn(async move {
                let entries =
                    list(&client, READ_DIRECTORY, "resources", Some(&dir), &budget).await?;
                Ok::<_, anyhow::Error>((order, dir, entries))
            });
        }
        // Apply each batch in request order, independent of response order.
        let mut batch = [const { None }; CONCURRENT_DIRECTORIES];
        while let Some(result) = pending.join_next().await {
            let (order, dir, entries) = result??;
            batch[order] = Some((dir, entries));
        }
        for (dir, entries) in batch.into_iter().flatten() {
            let prefix = format!("{dir}/");
            for desc in entries {
                let uri = desc["uri"]
                    .as_str()
                    .context("directory child missing URI")?;
                let child = uri
                    .strip_prefix(&prefix)
                    .context("directory returned unrelated URI")?;
                ensure!(
                    !child.is_empty() && !child.contains('/'),
                    "expected a direct directory child"
                );
                ensure!(seen.len() <= 100_000, "oversized skill directory");
                if seen.contains(uri) {
                    continue;
                }
                paths.bytes.charge(uri_storage(uri))?;
                seen.insert(uri.to_owned());
                let entry = Entry::resource(uri, &desc);
                if matches!(entry.kind, Kind::Directory) {
                    paths.bytes.charge(uri_storage(uri))?;
                    dirs.push(uri.to_owned());
                }
                match manifests.remove(uri) {
                    Some(file) => project_skill_file(paths, uri, file, Some(entry))?,
                    None => add_skill_file(paths, uri, entry)?,
                }
            }
        }
    }
    Ok(())
}

/// Snapshot enumerable names and optionally include concrete URIs from resource templates.
pub(crate) async fn catalog(
    client: &Client,
    extra: &[String],
    helper: &Path,
    mut paths: Paths,
) -> Result<Tree> {
    let caps = &client
        .peer_info()
        .context("missing server capabilities")?
        .capabilities;
    let skill_settings = caps.extensions.as_ref().and_then(|e| e.get(SKILLS));
    let budget = &paths.bytes;
    let discover = |supported, method, field| async move {
        if supported {
            list(client, method, field, None, budget).await
        } else {
            Ok(Vec::new())
        }
    };
    let (resources, skills, tools) = tokio::try_join!(
        discover(caps.resources.is_some(), "resources/list", "resources"),
        discover(skill_settings.is_some(), LIST_SKILLS, "skills"),
        discover(caps.tools.is_some(), "tools/list", "tools"),
    )?;
    for uri in extra {
        add_resource(&mut paths, uri, Entry::resource(uri, &Value::Null))?;
    }
    for desc in resources {
        let uri = desc["uri"].as_str().context("resource missing URI")?;
        add_resource(&mut paths, uri, Entry::resource(uri, &desc))?;
    }
    let directory_read =
        skill_settings.and_then(|settings| settings["directoryRead"].as_bool()) == Some(true);
    add_skills(client, &mut paths, &skills, directory_read).await?;
    for desc in tools {
        let name = desc["name"].as_str().context("missing tool name")?;
        let entry = paths.tool_entry(name, &desc, helper)?;
        paths.insert(vec!["tools".into(), component(name)], entry)?;
    }
    Tree::build(paths)
}

async fn request(
    client: &Client,
    request: ClientRequest,
    deadline: Duration,
) -> Result<ServerResult, ServiceError> {
    // Let rmcp cancel timed-out requests so their HTTP POST slots can be reused.
    client
        .send_request_with_option(request, PeerRequestOptions::with_timeout(deadline))
        .await?
        .await_response()
        .await
}

/// Return original bytes for a single resource, or lossless JSON for a multipart reply.
pub(crate) async fn read(client: &Client, resource: &Resource) -> Result<Data> {
    let fetched = FetchTime::now();
    // The mount owns the TTL and invalidation. Refilling from the SDK's separate
    // response cache would restart a TTL on bytes fetched before a write.
    let message = ClientRequest::ReadResourceRequest(ReadResourceRequest::new(
        ReadResourceRequestParams::new(resource.uri.as_str()),
    ));
    let ServerResult::ReadResourceResult(result) =
        request(client, message, REQUEST_TIMEOUT).await?
    else {
        bail!("expected a resources/read result")
    };
    let resource = resource.clone();
    tokio::task::spawn_blocking(move || resource_data(result, &resource, fetched)).await?
}

fn resource_data(
    result: ReadResourceResult,
    resource: &Resource,
    fetched: FetchTime,
) -> Result<Data> {
    let ttl = if result
        .result_type
        .as_ref()
        .is_none_or(|kind| kind.is_complete())
    {
        result
            .ttl_ms
            .map(Duration::from_millis)
            .unwrap_or(cache::TTL)
    } else {
        Duration::ZERO
    };
    let mut contents = result.contents;
    let (bytes, mime) = if contents.len() == 1 {
        match contents.pop().unwrap() {
            ResourceContents::TextResourceContents {
                text, mime_type, ..
            } => (text.into_bytes(), mime_type),
            ResourceContents::BlobResourceContents {
                blob, mime_type, ..
            } => (STANDARD.decode(blob)?, mime_type),
            _ => bail!("unsupported resource content"),
        }
    } else {
        (
            serde_json::to_vec(&contents)?,
            Some("application/json".into()),
        )
    };
    if let Some(n) = resource.expected_size {
        ensure!(bytes.len() as u64 == n, "skill file size mismatch");
    }
    let digest = Sha256::digest(&bytes);
    if let Some(hash) = resource.digest.as_deref() {
        ensure!(
            format!("sha256:{digest:x}") == hash,
            "skill file digest mismatch"
        );
    }
    Ok(Data {
        bytes: bytes.into(),
        // A runtime MIME type becomes an extended attribute, which Linux limits to 64 KiB.
        mime: mime.filter(|value| value.len() <= MAX_MIME_XATTR_BYTES),
        ttl,
        digest: digest.into(),
        fetched,
    })
}

/// Perform one tool call and serialize the selected payload for the mount.
pub(crate) async fn call(
    client: &Client,
    name: &str,
    args: Map<String, Value>,
) -> Result<ToolOutput> {
    let params = CallToolRequestParams::new(name.to_owned()).with_arguments(args);
    let message = ClientRequest::CallToolRequest(CallToolRequest::new(params));
    let ServerResult::CallToolResult(result) = request(client, message, REQUEST_TIMEOUT).await?
    else {
        return Err(ServiceError::UnexpectedResponse.into());
    };
    tokio::task::spawn_blocking(move || {
        let (bytes, status) = if result.is_error == Some(true) {
            (serde_json::to_vec(&result), ToolStatus::Error)
        } else if let Some(value) = &result.structured_content {
            (serde_json::to_vec(value), ToolStatus::Json)
        } else if let [ContentBlock::Text(text)] = result.content.as_slice()
            && text.annotations.is_none()
        {
            (serde_json::to_vec(&text.text), ToolStatus::Text)
        } else {
            (serde_json::to_vec(&result.content), ToolStatus::Json)
        };
        Ok(ToolOutput {
            bytes: bytes?,
            status,
        })
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::ROOT;
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, BufReader, Lines};
    use tokio::process::{Child, ChildStdout, Command};

    fn server_command(mode: &str) -> Vec<OsString> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        vec![
            "python3".into(),
            root.join("../tests/mcp_server.py").into(),
            mode.into(),
        ]
    }

    #[tokio::test]
    async fn paginated_discovery_admits_entries_and_cursor_together() {
        let command = server_command("--modern");
        let service = connect("stdio://", &command, None, &[], false)
            .await
            .unwrap();
        let servers = Paths::for_mount(2, true).unwrap();
        let initial = servers[1].bytes.remaining();
        let entries = list(
            service.peer(),
            "resources/list",
            "resources",
            None,
            &servers[0].bytes,
        )
        .await
        .unwrap();
        let charged = initial - servers[1].bytes.remaining();

        // The normal fixture returns two resource pages with one continuation.
        let only_entries = CatalogBudget::with_limit(charged);
        only_entries.charge_page(&entries, None).unwrap();
        assert!(only_entries.remaining() > 0);

        let short = CatalogBudget::with_limit(charged - 1);
        let error = list(service.peer(), "resources/list", "resources", None, &short)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("catalog exceeds mount byte limit"));
        service.cancel().await.unwrap();
    }

    async fn http_fixture(args: &[&str]) -> (Child, Lines<BufReader<ChildStdout>>, String) {
        let command = server_command("--http");
        let mut server = Command::new(&command[0])
            .args(&command[1..])
            .args(args)
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
        let port: u16 = timeout(Duration::from_secs(10), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .expect("HTTP fixture exited before reporting its port")
            .parse()
            .unwrap();
        (server, lines, format!("http://127.0.0.1:{port}/mcp"))
    }

    #[test]
    fn streamable_http_session() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (_server, _lines, uri) = http_fixture(&[]).await;
            let service = connect(&uri, &[], None, &[], false).await.unwrap();
            let tree = catalog(service.peer(), &[], Path::new("mcpfs"), Paths::default())
                .await
                .unwrap();
            assert!(tree.node(ROOT).unwrap().child("tools").is_some());
            let result = call(service.peer(), "do_stuff", Map::new()).await.unwrap();
            assert_eq!(result.status, ToolStatus::Json);
            assert_eq!(result.bytes, b"{}");
            service.cancel().await.unwrap();
        });
    }

    #[tokio::test]
    async fn catalog_extensions_preserve_metadata_over_stdio() {
        let command = server_command("--extension-meta");
        let service = connect("stdio://", &command, None, &[], false)
            .await
            .unwrap();
        check_extension_discovery(service).await;
    }

    #[tokio::test]
    async fn catalog_extensions_preserve_metadata_over_streamable_http() {
        for args in [
            &["--extension-meta"][..],
            &["--extension-meta", "--http-json"],
            &["--extension-meta", "--resume-extension"],
        ] {
            let (_server, _lines, uri) = http_fixture(args).await;
            let service = connect(&uri, &[], None, &[], false).await.unwrap();
            check_extension_discovery(service).await;
        }
    }

    async fn check_extension_discovery(service: Session) {
        let client = service.peer();
        let tree = catalog(client, &[], Path::new("mcpfs"), Paths::default())
            .await
            .unwrap();
        let skill_file = |parts: &[&str]| {
            parts.iter().fold(tree.node(ROOT).unwrap(), |node, part| {
                tree.node(node.child(part).unwrap()).unwrap()
            })
        };
        let skill = skill_file(&["skills", "org", "demo", "SKILL.md"]);
        let frontmatter: Value = serde_json::from_slice(&skill.entry.attrs[FRONTMATTER]).unwrap();
        assert_eq!(frontmatter["name"], "demo");
        assert_eq!(frontmatter["description"], "Fixture skill");
        assert_eq!(
            skill_file(&["skills", "live", "refs", "today"]).entry.attrs[MIME],
            b"text/plain"
        );
        // The first page resembles a standard ListResourcesResult, which would drop
        // the extension's descriptor fields. The second has a nameless directory.
        let directory = list(
            client,
            "resources/directory/read",
            "resources",
            Some("skill://live"),
            &CatalogBudget::default(),
        )
        .await
        .unwrap();
        assert_eq!(directory.len(), 2);
        let digest = format!("sha256:{:x}", Sha256::digest(b"skill://live/SKILL.md\n"));
        assert_eq!(directory[0]["digest"], digest);
        assert_eq!(directory[1]["uri"], "skill://live/refs");
        service.cancel().await.unwrap();
    }

    #[test]
    fn streamable_http_timeout_releases_the_post_slot() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (_server, mut lines, uri) = http_fixture(&["--stall-post"]).await;
            let config = StreamableHttpClientTransportConfig::with_uri(uri)
                .max_concurrent_requests(1)
                .reinit_on_expired_session(false);
            let transport = StreamableHttpClientTransport::with_client(
                crate::http::BoundedHttpClient::new().unwrap(),
                config,
            );
            let service = Cache::default()
                .serve_with_lifecycle(transport, ClientLifecycleMode::Initialize)
                .await
                .unwrap();
            let client = service.peer();
            let stalled = timeout(Duration::from_secs(10), lines.next_line());
            let (result, marker) = tokio::join!(call(client, "do_stuff", Map::new()), stalled);
            assert_eq!(marker.unwrap().unwrap().as_deref(), Some("stalled"));
            let Err(error) = result else {
                panic!("expected the tool call to time out");
            };
            assert!(
                matches!(error.downcast_ref::<ServiceError>(), Some(ServiceError::Timeout { timeout }) if *timeout == REQUEST_TIMEOUT)
            );

            // The fixture is still holding the first POST before its headers.
            let result = call(client, "lookup", Map::new()).await.unwrap();
            assert_eq!(result.bytes, b"{}");
            service.cancel().await.unwrap();
        });
    }

    #[test]
    fn omits_runtime_mime_larger_than_an_xattr() {
        let resource = Resource {
            uri: "test://fixture/resource".into(),
            digest: None,
            expected_size: None,
        };
        let result = serde_json::from_value(json!({
            "contents": [{
                "uri": resource.uri,
                "text": "resource bytes",
                "mimeType": "x".repeat(MAX_MIME_XATTR_BYTES + 1),
            }],
        }))
        .unwrap();
        let data = resource_data(result, &resource, FetchTime::now()).unwrap();
        assert_eq!(data.bytes.as_ref(), b"resource bytes");
        assert!(data.mime.is_none());
    }

    #[test]
    fn rejects_legacy_sse_schemes() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        for scheme in ["sse+http", "sse+https"] {
            let uri = format!("{scheme}://127.0.0.1:0/sse");
            let error = rt
                .block_on(connect(&uri, &[], None, &[], false))
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "expected an http(s) endpoint or stdio://"
            );
        }
    }

    #[test]
    fn only_populated_directories_appear_in_the_catalog() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            for (mode, extra, expected) in [
                ("--tools-only", vec![], vec!["tools"]),
                ("--resources-only", vec![], vec!["resources"]),
                ("--empty-lists", vec![], vec![]),
                (
                    "--empty-lists",
                    vec!["skill://one/SKILL.md".into()],
                    vec!["resources", "skills"],
                ),
                (
                    "--tools-only",
                    vec!["records://one".into()],
                    vec!["resources", "tools"],
                ),
            ] {
                let service = connect("stdio://", &server_command(mode), None, &[], false)
                    .await
                    .unwrap();
                let tree = catalog(service.peer(), &extra, Path::new("mcpfs"), Paths::default())
                    .await
                    .unwrap();
                let root = tree.node(ROOT).unwrap();
                assert_eq!(
                    root.children
                        .iter()
                        .map(|(name, _)| name.as_str())
                        .collect::<Vec<_>>(),
                    expected
                );
                assert_eq!(root.nlink as usize, 2 + expected.len());
                service.cancel().await.unwrap();
            }
        });
    }

    #[test]
    fn dynamic_skill_directory_preserves_nested_manifest() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let service = connect("stdio://", &server_command("--modern"), None, &[], false)
                .await
                .unwrap();
            let client = service.peer();
            let shared = "skill://live/refs/today";
            let nested_uri = "skill://live/refs/SKILL.md";
            let digest = format!("sha256:{:064}", 0);
            let nested = json!({
                "uri": nested_uri,
                "frontmatter": {"name": "refs", "description": "Nested skill"},
                "resources": [
                    {"uri": nested_uri, "digest": digest, "size": 0},
                    {"uri": shared, "digest": digest, "size": shared.len() + 1, "description": "Shared reference"},
                ],
            });
            let parent = json!({
                "uri": "skill://live/SKILL.md",
                "frontmatter": {"name": "live", "description": "Dynamic enclosing skill"},
                "resources": "dynamic",
            });
            for skills in [[nested.clone(), parent.clone()], [parent, nested]] {
                let mut paths = Paths::default();
                add_skills(client, &mut paths, &skills, true).await.unwrap();
                let entry = catalog_resource(&paths, shared).unwrap();
                assert_eq!(entry.attrs[MIME], b"text/plain");
                assert_eq!(entry.attrs[DESCRIPTION], b"Shared reference");
                let Kind::Resource(resource) = &entry.kind else {
                    panic!("expected a skill file");
                };
                assert!(
                    read(client, resource)
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("digest mismatch")
                );
            }
            service.cancel().await.unwrap();
        });
    }

    #[tokio::test]
    async fn equivalent_manifest_rows_project_each_file_once() {
        let service = connect("stdio://", &server_command("--modern"), None, &[], false)
            .await
            .unwrap();
        let uri = "repo://manual/SKILL.md";
        let support = "repo://manual/guide.txt";
        let digest = format!("sha256:{:064}", 0);
        let entry = json!({"uri": uri, "digest": digest, "size": 4});
        let guide = json!({"uri": support, "digest": digest, "size": 7, "name": "Guide"});
        let mut charges = Vec::new();
        for files in [vec![&entry, &guide], vec![&entry, &guide, &guide, &entry]] {
            let skill = json!({"uri": uri, "frontmatter": {"name": "Manual"}, "resources": files});
            let mut paths = Paths::default();
            let initial = paths.bytes.remaining();
            add_skills(service.peer(), &mut paths, &[skill], false)
                .await
                .unwrap();
            charges.push(initial - paths.bytes.remaining());
            assert_eq!(
                catalog_resource(&paths, uri).unwrap().attrs[FRONTMATTER],
                br#"{"name":"Manual"}"#
            );
            assert_eq!(
                catalog_resource(&paths, support).unwrap().attrs[crate::tree::NAME],
                b"Guide"
            );
        }
        assert_eq!(charges[0], charges[1]);
        service.cancel().await.unwrap();
    }

    #[test]
    fn overlapping_manifests_validate_each_owner_and_retain_only_its_frontmatter() {
        let owner = "skill://team/SKILL.md";
        let nested = "skill://team/ops/SKILL.md";
        let digest = format!("sha256:{:064}", 0);
        let own_file = json!({"uri": owner, "digest": digest, "size": 3});
        let nested_file = json!({"uri": nested, "digest": digest, "size": 7});
        let parent = json!({"uri": owner, "resources": [&own_file, &nested_file]});
        let skill = json!({"uri": nested, "frontmatter": "first", "resources": [&nested_file]});
        let updated = json!({"uri": nested, "frontmatter": "latest", "resources": "dynamic"});
        let skills = [skill.clone(), updated, parent.clone()];
        let manifests = SkillManifests::collect(&skills, &CatalogBudget::default()).unwrap();
        assert_eq!(manifests.files.len(), 2);
        assert_eq!(manifests.files[nested].frontmatter, Some(&json!("latest")));
        assert_eq!(
            manifests.files[nested].integrity,
            Some((digest.as_str(), 7))
        );

        for (field, different) in [
            ("size", json!(8)),
            ("digest", json!(format!("sha256:{:064}", 1))),
        ] {
            let mut conflicting = nested_file.clone();
            conflicting[field] = different;
            let single = json!({"uri": nested, "resources": [&nested_file, &conflicting]});
            let other = json!({"uri": nested, "resources": [&conflicting]});
            for skills in [vec![single], vec![parent.clone(), other]] {
                let error = SkillManifests::collect(&skills, &CatalogBudget::default())
                    .err()
                    .unwrap();
                assert!(error.to_string().contains("conflicting skill manifests"));
            }
        }
        // A different manifest listing this entry cannot satisfy its owner's requirement.
        let missing = json!({"uri": nested, "resources": []});
        let error = SkillManifests::collect(&[parent, missing], &CatalogBudget::default())
            .err()
            .unwrap();
        assert!(error.to_string().contains("skill manifest omits"));
    }

    #[test]
    fn stdio_discovery_and_integrity() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            for mode in ["--modern", "--legacy", "--corrupt"] {
                let cmd = server_command(mode);
                let service = connect("stdio://", &cmd, None, &[], false).await.unwrap();
                let tree = catalog(service.peer(), &[], Path::new("mcpfs"), Paths::default())
                    .await
                    .unwrap();
                let mut node = tree.node(ROOT).unwrap();
                for part in ["skills", "org", "demo", "SKILL.md"] {
                    node = tree.node(node.child(part).unwrap()).unwrap();
                }
                let Kind::Resource(resource) = &node.entry.kind else {
                    panic!("expected a skill file")
                };
                let data = read(service.peer(), resource).await;
                if mode == "--corrupt" {
                    assert!(data.err().unwrap().to_string().contains("digest mismatch"));
                } else {
                    assert!(data.unwrap().bytes.starts_with(b"---"));
                }
                service.cancel().await.unwrap();
            }
        });
    }
}
