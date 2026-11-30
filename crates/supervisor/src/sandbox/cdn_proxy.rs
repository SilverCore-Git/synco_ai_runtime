//! Relais `cdn` du superviseur (docs/plan/10 §4.3, catalogue L14 §5.2 ; étape 2, L15-cdn) : seule voie par
//! laquelle un worker atteint le CDN de Synco, sur le patron du proxy `web` ([`super::web_proxy`]).
//!
//! Un socket `<run_dir>/w-<n>-<pid>/cdn.sock` (`0600`) par worker, monté avec `llm.sock` sous `/run/synco/`,
//! **seulement** si `[cdn] base_url` est valide. Une seule requête est admise :
//!
//! `GET /object` avec `x-synco-object` (chemin d'objet rendu par `POST /api/runtime/v1/e2ee/files/:fileId/download`,
//! exactement `/v1/files/<uuid>`) et `x-synco-cdn-ticket` (ticket `sct1` `down` de la même réponse).
//!
//! Le superviseur appelle **seulement** l'hôte de `[cdn] base_url` (jamais une URL fournie par l'API ou le
//! worker), en `https`, sans redirection, résolution publique seulement (comme le mandataire LLM), avec
//! `Authorization: Bearer <ticket>`. Il ne vérifie pas la signature (le CDN le fait) mais refuse tout ticket
//! qui n'est pas un `down` de **cet** objet, expiré, ou de plus de 60 s de vie. Corps ≤ 256 Kio + 4 Kio,
//! connexion 10 s, total 20 s, 20 lectures par fenêtre de `maxTurnDurationSecs` et 100 par worker, 2
//! connexions par worker et 8 pour le runtime. Une révocation de délégation ferme le socket et coupe les
//! requêtes en cours ; une révocation reçue pendant le lancement empêche le socket d'être servi.
//!
//! Erreurs rendues au worker : `{ "error": "<code>", "status"?: <HTTP du CDN> }`, codes `cdn_refused`
//! (requête mal formée, chemin ou méthode, quota, révocation : seul le statut HTTP les distingue),
//! `cdn_too_large` (413), `cdn_timeout` (504), `cdn_status` (502, statut du CDN ou CDN injoignable).
//!
//! Journaux et métriques : aucun ticket, aucun chemin d'objet ; codes et comptes seulement (P9).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Semaphore, watch};
use zeroize::Zeroizing;

use super::web_proxy::{CONN_LIFE_SLACK, Counters, LimitedListener, SearchProvider, lock, refuse, search_base_allowed};
use crate::launcher::BoxFuture;

/// Nom du socket, à côté de `llm.sock`.
pub const CDN_SOCKET_NAME: &str = "cdn.sock";
/// Objet lu au plus : 256 Kio en clair + 4 Kio (étiquettes et en-têtes de format).
pub const MAX_OBJECT_BYTES: usize = 256 * 1024 + 4 * 1024;
/// Vie d'un ticket accepté (10 §4.3, 09 §4.2).
pub const MAX_TICKET_LIFETIME_SECS: u64 = 60;
/// Connexion au CDN.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Durée totale d'une lecture.
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);
/// Connexions par worker.
pub const CONNECTIONS_PER_WORKER: usize = 2;
/// Connexions pour tout le runtime.
pub const CONNECTIONS_PER_RUNTIME: usize = 8;
/// Longueur maximale d'un ticket.
const TICKET_MAX_LEN: usize = 2048;
/// En-tête du chemin d'objet.
pub const OBJECT_HEADER: &str = "x-synco-object";
/// En-tête du ticket.
pub const TICKET_HEADER: &str = "x-synco-cdn-ticket";
/// Révocations récentes gardées (par utilisateur) pour la course au lancement.
const RECENT_REVOCATIONS_MAX: usize = 10_000;
/// Au-delà, une révocation ne peut plus concerner un lancement en cours.
const RECENT_REVOCATION_TTL: Duration = Duration::from_secs(600);
/// Corps JSON du `429` d'une connexion sans place.
const BUSY_BODY: &str = r#"{"error":"cdn_refused"}"#;

// ---------------------------------------------------------------------------
// Configuration (`[cdn]` du fichier du runtime ; aucune valeur ne vient de l'API ni du pipe)
// ---------------------------------------------------------------------------

/// Section `[cdn]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CdnSettings {
    /// URL de base du CDN de Synco (`https`, port 443, nom public, sans chemin ni identifiants) ; absente :
    /// aucun relais, les outils de fichiers restent à l'appareil.
    #[serde(default)]
    pub base_url: Option<String>,
    /// Quotas (09 §4.2).
    #[serde(default)]
    pub quotas: CdnQuotas,
}

/// Quotas du relais (09 §4.2), réglables.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct CdnQuotas {
    /// Lectures par fenêtre de `maxTurnDurationSecs` et par worker.
    pub per_window: u32,
    /// Lectures par worker.
    pub per_worker: u32,
}

impl Default for CdnQuotas {
    fn default() -> Self {
        Self { per_window: 20, per_worker: 100 }
    }
}

/// Contrôles de la section `[cdn]` ; `Err` = message.
pub fn validate_settings(c: &CdnSettings) -> Result<(), String> {
    if let Some(url) = &c.base_url {
        let host_only = reqwest::Url::parse(url).is_ok_and(|u| matches!(u.path(), "" | "/"));
        if !host_only || !search_base_allowed(SearchProvider::Staan, url, false) {
            return Err("cdn.base_url : https (port 443), nom public, sans chemin, identifiants ni requête".to_owned());
        }
    }
    let q = c.quotas;
    if [q.per_window, q.per_worker].iter().any(|&v| v == 0 || v > 100_000) {
        return Err("cdn.quotas : de 1 à 100 000".to_owned());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Contrôles des en-têtes de la requête
// ---------------------------------------------------------------------------

fn is_lower_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// Identifiant d'un chemin d'objet : exactement `/v1/files/<uuid minuscule>` (aucune requête, aucun segment).
#[must_use]
pub fn object_id(path: &str) -> Option<&str> {
    path.strip_prefix("/v1/files/").filter(|id| is_lower_uuid(id))
}

#[derive(Deserialize)]
struct TicketClaims {
    op: String,
    fid: String,
    iat: u64,
    exp: u64,
}

/// Ticket `sct1.<kid>.<contenu>.<signature>` : forme, `op = down`, `fid` = objet demandé, vie ≤ 60 s, pas
/// expiré à `now`. La signature n'est pas vérifiée ici (le CDN le fait avec la clé publique de l'API).
#[must_use]
pub fn ticket_allowed(ticket: &str, object: &str, now: u64) -> bool {
    if ticket.is_empty()
        || ticket.len() > TICKET_MAX_LEN
        || !ticket.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return false;
    }
    let parts: Vec<&str> = ticket.split('.').collect();
    let [prefix, kid, content, signature] = parts.as_slice() else { return false };
    if *prefix != "sct1" || kid.is_empty() || signature.is_empty() {
        return false;
    }
    let Some(claims) =
        synco_e2ee::encoding::from_b64u(content).ok().and_then(|raw| serde_json::from_slice::<TicketClaims>(&raw).ok())
    else {
        return false;
    };
    claims.op == "down"
        && claims.fid == object
        && claims.exp > now
        && claims.exp.saturating_sub(claims.iat) <= MAX_TICKET_LIFETIME_SECS
}

// ---------------------------------------------------------------------------
// Transport (injectable pour les tests : aucun appel réseau réel)
// ---------------------------------------------------------------------------

/// Raisons d'échec d'une lecture (codes machine rendus au worker).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdnFailure {
    /// `cdn_too_large` (413).
    TooLarge,
    /// `cdn_timeout` (504).
    Timeout,
    /// `cdn_status` (502) avec le statut du CDN.
    Status(u16),
    /// `cdn_status` (502) sans statut : CDN injoignable ou réponse illisible.
    Unreachable,
}

impl CdnFailure {
    /// Code machine.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "cdn_too_large",
            Self::Timeout => "cdn_timeout",
            Self::Status(_) | Self::Unreachable => "cdn_status",
        }
    }

    fn response(self) -> Response {
        match self {
            Self::TooLarge => refuse(StatusCode::PAYLOAD_TOO_LARGE, "cdn_too_large"),
            Self::Timeout => refuse(StatusCode::GATEWAY_TIMEOUT, "cdn_timeout"),
            Self::Unreachable => refuse(StatusCode::BAD_GATEWAY, "cdn_status"),
            Self::Status(s) => (
                StatusCode::BAD_GATEWAY,
                [(header::CONTENT_TYPE, "application/json")],
                json!({ "error": "cdn_status", "status": s }).to_string(),
            )
                .into_response(),
        }
    }
}

/// Un `GET` de l'objet au CDN configuré : rend le corps (≤ `max`) d'un `200`, sinon l'échec.
pub trait CdnTransport: Send + Sync + 'static {
    /// `path` = `/v1/files/<uuid>` déjà contrôlé ; l'hôte est celui de la configuration.
    fn get(&self, path: String, ticket: Zeroizing<String>, max: usize) -> BoxFuture<'_, Result<Bytes, CdnFailure>>;
}

/// Transport de production : client `reqwest` unique, `https` seulement, sans redirection ni mandataire,
/// résolution publique seulement ([`super::proxy::PublicOnlyResolver`]), hôte fixe.
#[derive(Debug)]
pub struct ReqwestCdn {
    base: String,
    client: reqwest::Client,
}

impl ReqwestCdn {
    /// Client pour `base_url` (déjà validée par [`validate_settings`]).
    pub fn new(base_url: &str) -> Result<Self, &'static str> {
        let client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(true)
            .dns_resolver(Arc::new(super::proxy::PublicOnlyResolver))
            .user_agent(concat!("synco-ai-runtime/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| "cdn_proxy_client")?;
        Ok(Self { base: base_url.trim_end_matches('/').to_owned(), client })
    }
}

impl CdnTransport for ReqwestCdn {
    fn get(&self, path: String, ticket: Zeroizing<String>, max: usize) -> BoxFuture<'_, Result<Bytes, CdnFailure>> {
        Box::pin(async move {
            let mut auth = axum::http::HeaderValue::from_str(&format!("Bearer {}", ticket.as_str()))
                .map_err(|_| CdnFailure::Unreachable)?;
            auth.set_sensitive(true);
            let fail = |e: &reqwest::Error| if e.is_timeout() { CdnFailure::Timeout } else { CdnFailure::Unreachable };
            let mut resp = self
                .client
                .get(format!("{}{path}", self.base))
                .header(header::AUTHORIZATION, auth)
                .header(header::ACCEPT, "application/octet-stream")
                .header(header::ACCEPT_ENCODING, "identity")
                .send()
                .await
                .map_err(|e| fail(&e))?;
            let status = resp.status().as_u16();
            if status != 200 {
                return Err(CdnFailure::Status(status));
            }
            if resp.content_length().and_then(|n| usize::try_from(n).ok()).is_some_and(|n| n > max) {
                return Err(CdnFailure::TooLarge);
            }
            let mut buf: Vec<u8> = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| fail(&e))? {
                if buf.len().saturating_add(chunk.len()) > max {
                    return Err(CdnFailure::TooLarge);
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(Bytes::from(buf))
        })
    }
}

// ---------------------------------------------------------------------------
// Proxy
// ---------------------------------------------------------------------------

/// Route d'un worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdnRoute {
    /// Propriétaire de la conversation (révocation de sa délégation).
    pub user_id: String,
    /// Fenêtre des quotas par tour (`maxTurnDurationSecs`).
    pub window_secs: u64,
    /// Instant où la route a été décidée (avant la prise du bail) : une révocation reçue depuis empêche
    /// le socket d'être servi (course entre la révocation et le lancement du worker).
    pub granted_at: Instant,
}

impl CdnRoute {
    /// Route accordée maintenant.
    #[must_use]
    pub fn new(user_id: impl Into<String>, window_secs: u64) -> Self {
        Self { user_id: user_id.into(), window_secs, granted_at: Instant::now() }
    }
}

struct RouteCtx {
    proxy: Arc<CdnProxy>,
    route: CdnRoute,
    revoked: watch::Receiver<bool>,
    reads: Mutex<Counters>,
}

struct Registered {
    user_id: String,
    revoke: watch::Sender<bool>,
    socket: PathBuf,
    task: tokio::task::AbortHandle,
}

/// Relais partagé (transport, quotas, routes ouvertes).
pub struct CdnProxy {
    transport: Arc<dyn CdnTransport>,
    quotas: CdnQuotas,
    total_timeout: Duration,
    runtime_conns: Arc<Semaphore>,
    routes: Mutex<Vec<Registered>>,
    /// Dernière révocation par utilisateur.
    revoked_at: Mutex<HashMap<String, Instant>>,
}

impl core::fmt::Debug for CdnProxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CdnProxy").finish_non_exhaustive()
    }
}

impl CdnProxy {
    /// Relais de production pour `[cdn]` ; `None` si aucune `base_url`.
    pub fn from_settings(settings: &CdnSettings) -> Result<Option<Arc<Self>>, &'static str> {
        let Some(url) = &settings.base_url else { return Ok(None) };
        Ok(Some(Self::with_parts(settings.quotas, Arc::new(ReqwestCdn::new(url)?), TOTAL_TIMEOUT)))
    }

    /// Relais aux pièces injectées (tests : transport simulé, délai total réduit).
    #[must_use]
    pub fn with_parts(quotas: CdnQuotas, transport: Arc<dyn CdnTransport>, total_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            transport,
            quotas,
            total_timeout,
            runtime_conns: Arc::new(Semaphore::new(CONNECTIONS_PER_RUNTIME)),
            routes: Mutex::new(Vec::new()),
            revoked_at: Mutex::new(HashMap::new()),
        })
    }

    /// Sert `route` sur `listener` (socket `socket`) jusqu'à l'abandon de la tâche ou la révocation.
    pub fn serve(
        self: &Arc<Self>,
        listener: tokio::net::UnixListener,
        socket: PathBuf,
        route: CdnRoute,
    ) -> tokio::task::JoinHandle<()> {
        // Révoqué depuis la décision : rien n'est servi, le socket disparaît.
        let revoked_since = lock(&self.revoked_at).get(&route.user_id).is_some_and(|t| *t >= route.granted_at);
        if revoked_since {
            drop(listener);
            let _ = std::fs::remove_file(&socket);
            tracing::info!(code = "cdn_access_revoked", "socket cdn non servi (délégation retirée au lancement)");
            return tokio::spawn(async {});
        }
        let (tx, rx) = watch::channel(false);
        let user_id = route.user_id.clone();
        let ctx = Arc::new(RouteCtx {
            proxy: Arc::clone(self),
            route,
            revoked: rx.clone(),
            reads: Mutex::new(Counters { window_start: Instant::now(), window: 0, total: 0 }),
        });
        let app = axum::Router::new().fallback(handle).with_state(ctx);
        let listener = LimitedListener {
            inner: listener,
            worker: Arc::new(Semaphore::new(CONNECTIONS_PER_WORKER)),
            runtime: Arc::clone(&self.runtime_conns),
            busy_body: BUSY_BODY,
            max_life: self.total_timeout.saturating_add(CONN_LIFE_SLACK),
        };
        let mut stop = rx;
        let handle = tokio::spawn(async move {
            let shutdown = async move {
                let _ = stop.wait_for(|r| *r).await;
            };
            if axum::serve(listener, app).with_graceful_shutdown(shutdown).await.is_err() {
                tracing::debug!(code = "cdn_proxy_stopped", "relais cdn arrêté");
            }
        });
        let mut routes = lock(&self.routes);
        routes.retain(|r| !r.task.is_finished());
        routes.push(Registered { user_id, revoke: tx, socket, task: handle.abort_handle() });
        handle
    }

    /// Délégation de `user_id` révoquée : ferme le socket `cdn` de ses workers ; requêtes en cours coupées,
    /// connexions suivantes refusées (socket retiré). Rend le nombre fermé.
    pub fn revoke_user(&self, user_id: &str) -> usize {
        {
            let now = Instant::now();
            let mut recent = lock(&self.revoked_at);
            recent.retain(|_, t| now.saturating_duration_since(*t) < RECENT_REVOCATION_TTL);
            if recent.len() < RECENT_REVOCATIONS_MAX || recent.contains_key(user_id) {
                recent.insert(user_id.to_owned(), now);
            }
        }
        let mut routes = lock(&self.routes);
        let mut n = 0usize;
        routes.retain(|r| {
            if r.task.is_finished() {
                return false;
            }
            if r.user_id != user_id {
                return true;
            }
            let _ = r.revoke.send(true);
            let _ = std::fs::remove_file(&r.socket);
            n = n.saturating_add(1);
            false
        });
        if n > 0 {
            tracing::info!(code = "cdn_access_revoked", sockets = n, "socket cdn fermé (délégation retirée)");
        }
        n
    }

    /// Quotas : `Err` = refus sans appel sortant.
    fn admit(&self, ctx: &RouteCtx) -> Result<(), ()> {
        let now = Instant::now();
        let mut c = lock(&ctx.reads);
        if now.saturating_duration_since(c.window_start) >= Duration::from_secs(ctx.route.window_secs.max(1)) {
            c.window_start = now;
            c.window = 0;
        }
        if c.window >= self.quotas.per_window || c.total >= self.quotas.per_worker {
            return Err(());
        }
        c.window = c.window.saturating_add(1);
        c.total = c.total.saturating_add(1);
        Ok(())
    }

    async fn read(&self, object: &str, ticket: String) -> Response {
        let path = format!("/v1/files/{object}");
        let call = self.transport.get(path, Zeroizing::new(ticket), MAX_OBJECT_BYTES);
        match tokio::time::timeout(self.total_timeout, call).await {
            Ok(Ok(body)) => {
                tracing::debug!(code = "cdn_read_done", bytes = body.len(), "objet relayé");
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(body))
                    .unwrap_or_else(|_| CdnFailure::Unreachable.response())
            }
            Ok(Err(e)) => {
                tracing::info!(code = e.code(), "lecture au CDN en échec");
                e.response()
            }
            Err(_) => {
                tracing::info!(code = "cdn_timeout", "lecture au CDN trop longue");
                CdnFailure::Timeout.response()
            }
        }
    }
}

fn header_text<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut all = h.get_all(name).iter();
    let first = all.next()?;
    if all.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

async fn handle(State(ctx): State<Arc<RouteCtx>>, req: Request) -> Response {
    if *ctx.revoked.borrow() {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "cdn_refused");
    }
    let (parts, _body) = req.into_parts();
    if parts.uri.path_and_query().map(|p| p.as_str()) != Some("/object") {
        return refuse(StatusCode::NOT_FOUND, "cdn_refused");
    }
    if parts.method != Method::GET {
        return refuse(StatusCode::METHOD_NOT_ALLOWED, "cdn_refused");
    }
    // Une lecture n'a pas de corps.
    let has_body = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).is_some_and(|v| v != "0")
        || parts.headers.contains_key(header::TRANSFER_ENCODING);
    if has_body {
        return refuse(StatusCode::BAD_REQUEST, "cdn_refused");
    }
    let (Some(path), Some(ticket)) =
        (header_text(&parts.headers, OBJECT_HEADER), header_text(&parts.headers, TICKET_HEADER))
    else {
        return refuse(StatusCode::BAD_REQUEST, "cdn_refused");
    };
    let Some(object) = object_id(path) else { return refuse(StatusCode::BAD_REQUEST, "cdn_refused") };
    if !ticket_allowed(ticket, object, crate::clock::now_secs()) {
        return refuse(StatusCode::BAD_REQUEST, "cdn_refused");
    }
    let proxy = Arc::clone(&ctx.proxy);
    if proxy.admit(&ctx).is_err() {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "cdn_refused");
    }
    let work = proxy.read(object, ticket.to_owned());
    let mut revoked = ctx.revoked.clone();
    tokio::select! {
        r = work => r,
        _ = revoked.wait_for(|r| *r) => refuse(StatusCode::SERVICE_UNAVAILABLE, "cdn_refused"),
    }
}

#[cfg(test)]
mod tests;
