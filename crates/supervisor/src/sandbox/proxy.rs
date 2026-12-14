//! Mandataire LLM du superviseur (docs/plan/10 §4) : **seul accès réseau** d'un worker isolé.
//!
//! Un socket Unix par worker (`<run_dir>/w-<n>/llm.sock`, monté en lecture seule dans le bac à sable
//! sous `/run/synco/`). Le worker y parle HTTP/1.1 clair ; le mandataire relaie vers l'URL de base
//! du fournisseur **de cette conversation** (et d'aucun autre hôte), en TLS, sans suivre de
//! redirection, et :
//!
//! - n'accepte que deux requêtes (I2) : `POST` du chemin de chat et `GET` de la liste des modèles
//!   ([`allowed_request`]), sans chaîne de requête ;
//! - pour `openai`, `mistral`, `gemini`, `custom` : retire tout `authorization` du worker et ajoute
//!   `Authorization: Bearer <clé>` depuis la configuration du runtime (D1), clé cherchée avec le même
//!   identifiant que l'URL (B1, `Runtime::build_init`) ;
//! - pour `anthropic` (PC153) : seuls `content-type` et `accept` du worker sont relayés ; le mandataire ajoute
//!   `x-api-key: <clé>` et `anthropic-version`, l'hôte de la route est `api.anthropic.com` (jamais un autre),
//!   chemins `POST /messages` et `GET /models` (base `…/v1`) ;
//! - pour `gateway` : relaie l'`authorization` du worker (ticket `sgt1`), n'ajoute aucune clé, et ne
//!   joint qu'une adresse **publique** (résolveur [`PublicOnlyResolver`]) ;
//! - borne la mémoire qu'un worker peut lui faire consommer (I1) : 4 connexions par socket, place
//!   prise **avant** la lecture du corps, corps ≤ [`MAX_REQUEST_BYTES`] lu en 30 s au plus, octets en
//!   tampon plafonnés par worker et pour tout le runtime ;
//! - contrôle le **modèle** (15 §6.7) : le champ `model` du corps JSON d'un `POST` de chat doit figurer dans
//!   l'ensemble autorisé de la route ([`LlmRoute::allowed_models`], issu de la liste de l'admin) ; sinon
//!   `403 proxy_model_forbidden` ; corps non JSON, sans `model` ou ambigu → `400 proxy_model_missing` ; aucun
//!   appel au fournisseur dans les deux cas ([`check_model`]) ;
//! - refuse les outils **serveur** du fournisseur, les champs à effet externe et les contenus désignés par URL
//!   (L20 SR2) ([`check_body`]) et plafonne `max_tokens` : `403 proxy_body_forbidden` ;
//! - applique les quotas de D6 (I3) : débit d'appels, appels et tokens par tour (fenêtre
//!   `maxTurnDurationSecs`), tokens sur la vie du worker, débit et tokens pour tout le runtime ;
//!   tokens comptés d'après `usage` renvoyé par le fournisseur, sinon estimés (octets / 4) ; durée
//!   d'un appel ≤ min(`maxTurnDurationSecs`, 10 min).
//!
//! Refus : statut HTTP et corps `{"error":"proxy_<code>"}`, sans appel au fournisseur. Aucun corps ni
//! en-tête n'est journalisé.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::config::ProviderSecret;
use crate::launcher::{LlmBudget, LlmRoute};
use crate::ratelimit::TokenBucket;

/// Corps de requête maximal : l'historique d'une conversation est plafonné à 8 Mio sérialisés
/// (09 §4) ; une requête de chat (historique, définitions d'outils, résultats d'outils ≤ 256 Kio
/// chacun) n'a aucune raison légitime de le dépasser. La passerelle accepte 1 Mio.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;
/// Connexions simultanées par socket de worker (une requête à la fois par connexion HTTP/1.1).
pub const MAX_CONNECTIONS_PER_WORKER: usize = 4;
/// Octets de corps de requête en tampon pour un worker.
pub const WORKER_BUFFER_BYTES: usize = 16 * 1024 * 1024;
/// Octets de corps de requête en tampon pour tout le runtime.
pub const GLOBAL_BUFFER_BYTES: usize = 64 * 1024 * 1024;
/// Délai de lecture d'un corps de requête.
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Silence maximal de l'amont (09 §2).
pub const READ_TIMEOUT: Duration = Duration::from_secs(120);
/// Durée totale maximale d'un appel (09 §2).
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(600);
/// Débit d'appels par worker (par seconde, rafale).
pub const WORKER_CALLS_PER_SEC: (u32, u32) = (2, 5);
/// Corps de réponse JSON gardé pour y lire `usage`.
const USAGE_JSON_MAX: usize = 1024 * 1024;
/// Ligne SSE gardée pour y lire `usage`.
const USAGE_LINE_MAX: usize = 256 * 1024;

/// Quotas pour tout le runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeQuota {
    /// Appels par seconde (tous workers).
    pub calls_per_sec: u32,
    /// Rafale.
    pub calls_burst: u32,
    /// Tokens par heure (tous workers).
    pub tokens_per_hour: u64,
}

impl RuntimeQuota {
    /// Depuis la configuration : 8 workers × 300 000 tokens par tour (30 min) → 2 tours par heure
    /// pour chacun.
    #[must_use]
    pub fn from_config(config: &crate::config::Config) -> Self {
        let l = &config.limits;
        let workers = u64::try_from(l.max_workers).unwrap_or(u64::MAX);
        let turns_per_hour = 3_600u64.checked_div(l.max_turn_duration_secs).unwrap_or(1).max(1);
        Self {
            calls_per_sec: 20,
            calls_burst: 40,
            tokens_per_hour: workers.saturating_mul(l.max_tokens_per_turn).saturating_mul(turns_per_hour),
        }
    }
}

impl Default for RuntimeQuota {
    fn default() -> Self {
        Self { calls_per_sec: 20, calls_burst: 40, tokens_per_hour: 8 * 300_000 * 2 }
    }
}

#[derive(Debug)]
struct Window {
    start: Instant,
    calls: u64,
    tokens: u64,
}

impl Window {
    fn roll(&mut self, now: Instant, len: Duration) {
        if now.saturating_duration_since(self.start) >= len {
            *self = Self { start: now, calls: 0, tokens: 0 };
        }
    }
}

#[derive(Debug)]
struct RuntimeState {
    bucket: TokenBucket,
    hour: Window,
}

/// Mandataire partagé (clés des fournisseurs, clients HTTP, quotas et tampons du runtime).
pub struct LlmProxy {
    http: reqwest::Client,
    public_http: reqwest::Client,
    secrets: BTreeMap<String, ProviderSecret>,
    quota: RuntimeQuota,
    runtime: Mutex<RuntimeState>,
    global_bytes: Arc<Semaphore>,
}

impl core::fmt::Debug for LlmProxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LlmProxy").field("providers_with_key", &self.secrets.len()).finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct WorkerQuota {
    bucket: TokenBucket,
    turn: Window,
    tokens_total: u64,
}

struct RouteCtx {
    proxy: Arc<LlmProxy>,
    route: LlmRoute,
    base: String,
    bytes: Arc<Semaphore>,
    quota: Mutex<WorkerQuota>,
}

/// Adresse non publique (boucle locale, privée, lien local, métadonnées, ULA, non spécifiée,
/// multidiffusion, documentation…).
#[must_use]
pub fn ip_is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 (CGNAT)
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // ULA
                || (seg[0] & 0xffc0) == 0xfe80 // lien local
                || v6.to_ipv4_mapped().is_some_and(|v4| ip_is_private(IpAddr::V4(v4)))
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        }
    }
}

/// URL de base admise pour un fournisseur **configuré dans le runtime** : `https://…`, ou `http://`
/// vers la boucle locale (développement, tests), sans identifiants, requête ni fragment.
#[must_use]
pub fn base_url_allowed(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        let loopback = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        (u.scheme() == "https" || (u.scheme() == "http" && loopback))
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
            && u.host_str().is_some()
    })
}

/// Version de l'API Messages envoyée par le mandataire (`anthropic-version`), jamais choisie par le worker.
pub const ANTHROPIC_VERSION: &str = "2023-06-01";

/// URL de base admise pour `anthropic` : `https://api.anthropic.com[/v1]` (sans port ni identifiants), ou la
/// boucle locale en `http` (tests). La clé `x-api-key` ne part jamais vers un autre hôte (PC153).
#[must_use]
pub fn anthropic_base_url_allowed(url: &str) -> bool {
    base_url_allowed(url)
        && reqwest::Url::parse(url).is_ok_and(|u| {
            let loopback = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            loopback || (u.scheme() == "https" && u.host_str() == Some("api.anthropic.com") && u.port().is_none())
        })
}

/// URL de passerelle venue de la **politique de l'org** (donc de l'API) : `https` seulement, nom
/// d'hôte public (jamais `localhost`, `.local`, `.internal`, adresse IP privée, de lien local ou de
/// métadonnées). La résolution est filtrée en plus à la connexion ([`PublicOnlyResolver`]).
#[must_use]
pub fn gateway_url_allowed(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else { return false };
    let host = u.host_str().unwrap_or_default();
    let host_ok = match host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        Ok(ip) => !ip_is_private(ip),
        Err(_) => {
            let d = host.trim_end_matches('.').to_ascii_lowercase();
            d.contains('.')
                && !(d == "localhost"
                    || d.ends_with(".localhost")
                    || d.ends_with(".local")
                    || d.ends_with(".internal")
                    || d.ends_with(".home.arpa")
                    || d.ends_with(".lan"))
        }
    };
    u.scheme() == "https"
        && host_ok
        && u.port().is_none_or(|p| p == 443)
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none()
}

/// Résolveur qui écarte toute adresse non publique (passerelle désignée par l'API : pas de
/// requête vers le réseau interne de l'hébergeur, B1).
#[derive(Debug, Clone, Copy)]
pub struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.filter(|a| !ip_is_private(a.ip())).collect();
            if addrs.is_empty() {
                return Err("proxy_private_address".into());
            }
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// Couples (méthode, chemin) admis pour un fournisseur (I2) : chat et liste des modèles, chemins
/// relatifs à l'URL de base, **sans** chaîne de requête. API compatibles OpenAI : `POST
/// /chat/completions`, `GET /models` ; passerelle Synco : `POST /v1/chat/completions`, `GET /models`
/// (`Synco_AI_Gateway/src/app.rs`) ; OpenAI : aussi `POST /responses` (outils et raisonnement ensemble,
/// refusés par Chat Completions pour gpt-6-luna).
#[must_use]
pub fn allowed_request(provider: &str, method: &Method, path_and_query: &str) -> bool {
    let chat = match provider {
        "gateway" => "/v1/chat/completions",
        "anthropic" => "/messages",
        _ => "/chat/completions",
    };
    let responses = provider == "openai" && path_and_query == "/responses";
    (method == Method::POST && (path_and_query == chat || responses))
        || (method == Method::GET && path_and_query == "/models")
}

/// Refus du contrôle de modèle (15 §6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelRefusal {
    /// Corps non JSON, sans `model` textuel, ou `model` ambigu (clé répétée, autre casse) : `400 proxy_model_missing`.
    Missing,
    /// `model` hors de l'ensemble autorisé : `403 proxy_model_forbidden`.
    Forbidden,
}

impl ModelRefusal {
    fn response(self) -> Response {
        match self {
            Self::Missing => refuse(StatusCode::BAD_REQUEST, "proxy_model_missing"),
            Self::Forbidden => refuse(StatusCode::FORBIDDEN, "proxy_model_forbidden"),
        }
    }
}

/// Clés de premier niveau d'un corps de chat qui désignent le modèle, repérées **sans** interpréter le reste.
#[derive(Default)]
struct ModelKeys {
    /// Valeurs de la clé exacte `model`.
    exact: Vec<serde_json::Value>,
    /// Clés qui ne diffèrent de `model` que par la casse (un serveur à la lecture insensible à la casse, par
    /// exemple en Go, les confondrait avec `model`).
    lookalikes: usize,
}

impl<'de> serde::Deserialize<'de> for ModelKeys {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ModelKeys;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("un objet JSON")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<ModelKeys, A::Error> {
                let mut out = ModelKeys::default();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if key == "model" {
                        out.exact.push(map.next_value::<serde_json::Value>()?);
                    } else {
                        if key.eq_ignore_ascii_case("model") {
                            out.lookalikes = out.lookalikes.saturating_add(1);
                        }
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(out)
            }
        }
        d.deserialize_map(V)
    }
}

/// Contrôle du modèle demandé par le worker (15 §6.7, `proxy_model_forbidden`) : lit `model` dans le corps JSON
/// déjà lu en entier. Exige **exactement une** clé `model` textuelle, sans homonyme à la casse près (un serveur
/// amont qui lirait une autre occurrence contournerait le contrôle) ; refuse tout modèle hors de `allowed`.
///
/// # Errors
/// [`ModelRefusal::Missing`] si le corps n'est pas un objet JSON, n'a pas de `model` textuel unique ;
/// [`ModelRefusal::Forbidden`] si le modèle n'est pas dans `allowed` (liste vide : tout est refusé).
pub fn check_model(body: &[u8], allowed: &[String]) -> Result<(), ModelRefusal> {
    let keys: ModelKeys = serde_json::from_slice(body).map_err(|_| ModelRefusal::Missing)?;
    if keys.lookalikes > 0 || keys.exact.len() != 1 {
        return Err(if keys.exact.is_empty() && keys.lookalikes == 0 {
            ModelRefusal::Missing
        } else {
            ModelRefusal::Forbidden
        });
    }
    let Some(model) = keys.exact.first().and_then(serde_json::Value::as_str) else { return Err(ModelRefusal::Missing) };
    if allowed.iter().any(|m| m == model) { Ok(()) } else { Err(ModelRefusal::Forbidden) }
}

/// Objet JSON de premier niveau lu clé par clé, **sans** fusionner les doublons (un amont qui lirait la première
/// occurrence là où `serde_json::Value` garde la dernière contournerait le contrôle).
struct TopLevel(Vec<(String, serde_json::Value)>);

impl<'de> serde::Deserialize<'de> for TopLevel {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = TopLevel;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("un objet JSON")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<TopLevel, A::Error> {
                let mut out = Vec::new();
                while let Some(k) = map.next_key::<String>()? {
                    out.push((k, map.next_value::<serde_json::Value>()?));
                }
                Ok(TopLevel(out))
            }
        }
        d.deserialize_map(V)
    }
}

/// Champs de premier niveau qui déclenchent un outil ou un effet **côté fournisseur** (hôte arbitraire joint par
/// le fournisseur, hors compteur) ou un routage payant : refusés pour tous les fournisseurs.
const FORBIDDEN_KEYS: &[&str] = &[
    "mcp_servers",
    "container",
    "service_tier",
    "speed",
    "inference_geo",
    "web_search_options",
    "connectors",
    "extra_body",
    "betas",
    "fallbacks",
    // API Responses d'OpenAI : état ou gabarit conservé chez le fournisseur, exécution en tâche de fond.
    "previous_response_id",
    "conversation",
    "prompt",
    "background",
];

/// Valeur JSON lue **en refusant toute clé dupliquée**, à toute profondeur : un bloc
/// `{"type":"text",…,"type":"image"}` serait lu différemment par le contrôle et par un amont qui garde la première
/// occurrence (L20 SR2).
struct NoDup(serde_json::Value);

impl<'de> serde::Deserialize<'de> for NoDup {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = serde_json::Value;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("une valeur JSON")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(v.into())
            }
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(v.into())
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v).map(serde_json::Value::Number).ok_or_else(|| E::custom("nombre"))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(v.to_owned()))
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(v))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(NoDup(v)) = seq.next_element()? {
                    out.push(v);
                }
                Ok(serde_json::Value::Array(out))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    let NoDup(v) = map.next_value()?;
                    if out.insert(k, v).is_some() {
                        return Err(serde::de::Error::custom("clé dupliquée"));
                    }
                }
                Ok(serde_json::Value::Object(out))
            }
        }
        d.deserialize_any(V).map(NoDup)
    }
}

/// Profondeur maximale des blocs de contenu imbriqués (`tool_result` → blocs, `thinking` Mistral → blocs).
const MAX_CONTENT_DEPTH: usize = 4;

/// Bloc `image` / `document` d'Anthropic : seulement une source **incluse** (`base64`, ou `text` pour un document) ;
/// jamais `url` (le fournisseur va chercher l'hôte désigné), `file` (API Files du compte) ni `content`.
fn anthropic_inline_source(block: &serde_json::Map<String, serde_json::Value>, document: bool) -> bool {
    let kind = block.get("source").and_then(|s| s.get("type")).and_then(serde_json::Value::as_str);
    matches!(kind, Some("base64")) || (document && kind == Some("text"))
}

/// `image_url` d'une API compatible OpenAI : seulement une URL `data:` (image incluse), sous la forme objet
/// `{ "url": "data:…" }` ou chaîne.
fn data_url(v: Option<&serde_json::Value>) -> bool {
    let url = match v {
        Some(serde_json::Value::String(u)) => Some(u.as_str()),
        Some(serde_json::Value::Object(o)) => o.get("url").and_then(serde_json::Value::as_str),
        _ => None,
    };
    url.is_some_and(|u| u.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("data:")))
}

/// Contenu d'un message (L20 SR2) : texte, ou liste de blocs **en liste blanche**. Tout bloc désigné par URL
/// (image ou document en `source.type = url`, `image_url` http(s), `file`, `file_url`, `document_url`,
/// `input_file`, `input_image`…) ou de type inconnu est refusé : le fournisseur ne joint jamais un hôte choisi par
/// le worker. Seuls les contenus inclus (`base64`, `data:`) passent.
fn check_content(provider: &str, content: &serde_json::Value, depth: usize) -> Result<(), &'static str> {
    match content {
        serde_json::Value::Null | serde_json::Value::String(_) => Ok(()),
        serde_json::Value::Array(blocks) if depth < MAX_CONTENT_DEPTH => {
            blocks.iter().try_for_each(|b| check_block(provider, b, depth))
        }
        serde_json::Value::Array(_) => Err("content_too_deep"),
        _ => Err("bad_content"),
    }
}

fn check_block(provider: &str, block: &serde_json::Value, depth: usize) -> Result<(), &'static str> {
    let o = block.as_object().ok_or("bad_content")?;
    let ty = o.get("type").and_then(serde_json::Value::as_str).ok_or("url_content")?;
    let anthropic = provider == "anthropic";
    match ty {
        "text" | "redacted_thinking" => Ok(()),
        // Mistral : `thinking` porte une liste de blocs (`[{ "type": "text", … }]`) ; Anthropic : du texte signé.
        "thinking" => o.get("thinking").map_or(Ok(()), |t| check_content(provider, t, depth.saturating_add(1))),
        "tool_use" if anthropic => Ok(()),
        "tool_result" if anthropic => {
            o.get("content").map_or(Ok(()), |c| check_content(provider, c, depth.saturating_add(1)))
        }
        "image" if anthropic && anthropic_inline_source(o, false) => Ok(()),
        "document" if anthropic && anthropic_inline_source(o, true) => Ok(()),
        "image_url" if !anthropic && data_url(o.get("image_url")) => Ok(()),
        // API Responses d'OpenAI.
        "input_text" | "output_text" if !anthropic => Ok(()),
        "input_image" if !anthropic && data_url(o.get("image_url")) => Ok(()),
        _ => Err("url_content"),
    }
}

/// Élément `input[]` de l'API Responses : message (contenu en liste blanche), appel d'outil ou résultat d'outil.
/// Tout autre type (`item_reference` vers un élément conservé, outils serveur, `reasoning`…) est refusé.
fn check_input_item(provider: &str, item: &serde_json::Value) -> Result<(), &'static str> {
    let o = item.as_object().ok_or("input_item_not_object")?;
    match o.get("type").map(serde_json::Value::as_str) {
        None | Some(Some("message")) => o.get("content").map_or(Ok(()), |c| check_content(provider, c, 0)),
        Some(Some("function_call")) => Ok(()),
        Some(Some("function_call_output")) => o.get("output").map_or(Ok(()), |c| check_content(provider, c, 0)),
        _ => Err("bad_input_item"),
    }
}

/// Contrôle du corps d'un `POST` de chat (revue sécurité L17-anthropic, I1) : le mandataire ne laisse passer que
/// des outils **client** (`function` chez les API compatibles OpenAI, sans `type` ou `custom` chez Anthropic) ;
/// aucun outil serveur du fournisseur (recherche web, `web_fetch`, exécution de code, grounding Gemini, connecteurs
/// Mistral, MCP…) ni `container`/`mcp_servers`/`service_tier`/`speed`/`inference_geo`/`extra_body`. Plafonne
/// `max_tokens` (et `max_completion_tokens`, `max_output_tokens`) à `max_output` (0 = pas de plafond configuré). Clés
/// dupliquées : refus, à toute profondeur. Contenus de `messages[]` (et `system` chez Anthropic) en liste blanche,
/// jamais désignés par URL (L20 SR2, [`check_content`]). API Responses : `input[]` contrôlé élément par élément
/// ([`check_input_item`]), `instructions` en texte, `store` absent ou `false`.
///
/// # Errors
/// `Err(raison)` : motif court (jamais le contenu du corps) quand le corps est refusé.
pub fn check_body(provider: &str, body: &[u8], max_output: u64) -> Result<(), &'static str> {
    let top: TopLevel = serde_json::from_slice(body).map_err(|_| "body_not_object")?;
    for (i, (k, _)) in top.0.iter().enumerate() {
        if top.0.iter().take(i).any(|(o, _)| o.eq_ignore_ascii_case(k)) {
            return Err("duplicate_key");
        }
        if FORBIDDEN_KEYS.iter().any(|f| k.eq_ignore_ascii_case(f)) {
            return Err("forbidden_field");
        }
    }
    let get = |name: &str| top.0.iter().find(|(k, _)| k == name).map(|(_, v)| v);
    if let Some(tools) = get("tools") {
        let Some(list) = tools.as_array() else { return Err("tools_not_array") };
        for t in list {
            let ty = t.as_object().ok_or("tool_not_object")?.get("type");
            let ok = if provider == "anthropic" {
                ty.is_none_or(|v| v.as_str() == Some("custom"))
            } else {
                ty.and_then(serde_json::Value::as_str) == Some("function")
            };
            if !ok {
                return Err("server_tool");
            }
        }
    }
    if get("store").is_some_and(|v| v != &serde_json::Value::Bool(false)) {
        return Err("store_forbidden");
    }
    for key in ["max_tokens", "max_completion_tokens", "max_output_tokens"] {
        if let Some(v) = get(key) {
            let Some(n) = v.as_u64() else { return Err("bad_max_tokens") };
            if max_output > 0 && n > max_output {
                return Err("max_tokens_too_high");
            }
        }
    }
    // L20 SR2 : contenus désignés par URL, à toute profondeur, sur un corps relu sans aucune clé dupliquée.
    let NoDup(full) = serde_json::from_slice(body).map_err(|_| "duplicate_key")?;
    if let Some(messages) = full.get("messages") {
        for m in messages.as_array().ok_or("messages_not_array")? {
            if let Some(c) = m.as_object().ok_or("message_not_object")?.get("content") {
                check_content(provider, c, 0)?;
            }
        }
    }
    if let Some(system) = full.get("system") {
        check_content(provider, system, 0)?;
    }
    if let Some(instructions) = full.get("instructions")
        && !instructions.is_string()
    {
        return Err("bad_instructions");
    }
    match full.get("input") {
        None | Some(serde_json::Value::String(_)) => {}
        Some(serde_json::Value::Array(items)) => items.iter().try_for_each(|i| check_input_item(provider, i))?,
        Some(_) => return Err("bad_input"),
    }
    Ok(())
}

fn refuse(status: StatusCode, code: &'static str) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], format!("{{\"error\":\"{code}\"}}")).into_response()
}

fn client(public_only: bool) -> Result<reqwest::Client, &'static str> {
    let mut b = reqwest::Client::builder()
        .timeout(TOTAL_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("synco-ai-runtime/", env!("CARGO_PKG_VERSION")));
    if public_only {
        b = b.dns_resolver(Arc::new(PublicOnlyResolver)).https_only(true).no_proxy();
    }
    b.build().map_err(|_| "llm_proxy_client")
}

/// Connexion comptée (sa place est rendue à la fermeture).
struct LimitedConn {
    io: tokio::net::UnixStream,
    _permit: OwnedSemaphorePermit,
}

impl AsyncRead for LimitedConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for LimitedConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Écouteur qui n'accepte une connexion que s'il reste une place (les suivantes attendent dans la
/// file du noyau).
struct LimitedListener {
    inner: tokio::net::UnixListener,
    slots: Arc<Semaphore>,
}

impl axum::serve::Listener for LimitedListener {
    type Io = LimitedConn;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok(permit) = Arc::clone(&self.slots).acquire_owned().await else {
                // Sémaphore jamais fermé ; par prudence, on ralentit.
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            match self.inner.accept().await {
                Ok((io, addr)) => return (LimitedConn { io, _permit: permit }, addr),
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

impl LlmProxy {
    /// Mandataire avec les clés des fournisseurs (lues de la configuration, D1).
    pub fn new(secrets: BTreeMap<String, ProviderSecret>, quota: RuntimeQuota) -> Result<Arc<Self>, &'static str> {
        Ok(Arc::new(Self {
            http: client(false)?,
            public_http: client(true)?,
            secrets,
            quota,
            runtime: Mutex::new(RuntimeState {
                bucket: TokenBucket::new(quota.calls_per_sec, quota.calls_burst),
                hour: Window { start: Instant::now(), calls: 0, tokens: 0 },
            }),
            global_bytes: Arc::new(Semaphore::new(GLOBAL_BUFFER_BYTES)),
        }))
    }

    /// Sert `route` sur `listener` jusqu'à l'abandon de la tâche rendue. Refus si l'URL de base
    /// n'est pas admise (passerelle : [`gateway_url_allowed`] ou URL configurée).
    pub fn serve(
        self: &Arc<Self>,
        listener: tokio::net::UnixListener,
        route: LlmRoute,
    ) -> Result<tokio::task::JoinHandle<()>, &'static str> {
        let ok = if route.provider == "gateway" {
            base_url_allowed(&route.base_url) || gateway_url_allowed(&route.base_url)
        } else if route.provider == "anthropic" {
            anthropic_base_url_allowed(&route.base_url)
        } else {
            base_url_allowed(&route.base_url)
        };
        if !ok {
            return Err("llm_route_refused");
        }
        let (rate, burst) = WORKER_CALLS_PER_SEC;
        let ctx = Arc::new(RouteCtx {
            proxy: Arc::clone(self),
            base: route.base_url.trim_end_matches('/').to_owned(),
            route,
            bytes: Arc::new(Semaphore::new(WORKER_BUFFER_BYTES)),
            quota: Mutex::new(WorkerQuota {
                bucket: TokenBucket::new(rate, burst),
                turn: Window { start: Instant::now(), calls: 0, tokens: 0 },
                tokens_total: 0,
            }),
        });
        let app = axum::Router::new().fallback(handle).with_state(ctx);
        let listener = LimitedListener { inner: listener, slots: Arc::new(Semaphore::new(MAX_CONNECTIONS_PER_WORKER)) };
        Ok(tokio::spawn(async move {
            if axum::serve(listener, app).await.is_err() {
                tracing::debug!(code = "llm_proxy_stopped", "mandataire LLM arrêté");
            }
        }))
    }

    /// `x-api-key` du fournisseur `anthropic` (marqué sensible, jamais journalisé).
    fn api_key(&self, provider: &str) -> Option<HeaderValue> {
        let secret = self.secrets.get(provider)?;
        let mut v = HeaderValue::from_bytes(&secret.0).ok()?;
        v.set_sensitive(true);
        Some(v)
    }

    fn bearer(&self, provider: &str) -> Option<HeaderValue> {
        let secret = self.secrets.get(provider)?;
        let mut raw = Zeroizing::new(Vec::with_capacity(secret.0.len().saturating_add(7)));
        raw.extend_from_slice(b"Bearer ");
        raw.extend_from_slice(&secret.0);
        let mut v = HeaderValue::from_bytes(&raw).ok()?;
        v.set_sensitive(true);
        Some(v)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn estimate_tokens(bytes: usize) -> u64 {
    u64::try_from(bytes / 4).unwrap_or(u64::MAX)
}

/// Vérifie les quotas et réserve l'appel ; `Err` = code de refus (429).
fn admit(ctx: &RouteCtx, body_len: usize) -> Result<(), &'static str> {
    let now = Instant::now();
    let b: LlmBudget = ctx.route.budget;
    let estimate = estimate_tokens(body_len).saturating_add(b.max_output_tokens_per_call);
    let mut rt = lock(&ctx.proxy.runtime);
    rt.hour.roll(now, Duration::from_secs(3_600));
    if rt.hour.tokens.saturating_add(estimate) > ctx.proxy.quota.tokens_per_hour {
        return Err("proxy_runtime_token_budget");
    }
    let mut q = lock(&ctx.quota);
    q.turn.roll(now, Duration::from_secs(b.max_turn_duration_secs.max(1)));
    if q.turn.calls >= b.max_steps_per_turn {
        return Err("proxy_call_budget");
    }
    if q.turn.tokens.saturating_add(estimate) > b.max_tokens_per_turn
        || q.tokens_total.saturating_add(estimate) > b.max_tokens_per_conversation
    {
        return Err("proxy_token_budget");
    }
    // Compteurs partagés (15 §2.5, §6.8) : budget de la conversation (parent et enfants), quota d'un enfant.
    for m in &ctx.route.meters {
        m.admit(estimate)?;
    }
    if !q.bucket.take(now) {
        return Err("proxy_rate_limited");
    }
    if !rt.bucket.take(now) {
        return Err("proxy_runtime_rate_limited");
    }
    q.turn.calls = q.turn.calls.saturating_add(1);
    rt.hour.calls = rt.hour.calls.saturating_add(1);
    Ok(())
}

fn charge(ctx: &RouteCtx, tokens: u64) {
    let mut q = lock(&ctx.quota);
    q.turn.tokens = q.turn.tokens.saturating_add(tokens);
    q.tokens_total = q.tokens_total.saturating_add(tokens);
    drop(q);
    for m in &ctx.route.meters {
        m.charge(tokens);
    }
    let mut rt = lock(&ctx.proxy.runtime);
    rt.hour.tokens = rt.hour.tokens.saturating_add(tokens);
}

/// Lit `usage` (`total_tokens`, sinon `prompt_tokens + completion_tokens`) dans un objet JSON.
#[must_use]
pub fn usage_tokens(v: &serde_json::Value) -> Option<u64> {
    let u = v.get("usage")?;
    // API Messages d'Anthropic (réponse JSON entière) : entrée + sortie.
    if u.get("input_tokens").is_some() || u.get("output_tokens").is_some() {
        return Some(
            anthropic_in(u).saturating_add(u.get("output_tokens").and_then(serde_json::Value::as_u64).unwrap_or(0)),
        );
    }
    u.get("total_tokens").and_then(serde_json::Value::as_u64).or_else(|| {
        let p = u.get("prompt_tokens").and_then(serde_json::Value::as_u64)?;
        let c = u.get("completion_tokens").and_then(serde_json::Value::as_u64).unwrap_or(0);
        Some(p.saturating_add(c))
    })
}

/// Tokens d'entrée d'un `usage` Anthropic (entrée, écriture et lecture du cache).
fn anthropic_in(u: &serde_json::Value) -> u64 {
    ["input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"]
        .iter()
        .filter_map(|k| u.get(*k).and_then(serde_json::Value::as_u64))
        .fold(0u64, u64::saturating_add)
}

/// Compteur d'une réponse : octets relayés et `usage` repéré (lignes SSE `data: {…}` ou corps JSON
/// entier, chacun borné). Facture à la fin du flux ou à son abandon.
struct Meter {
    ctx: Arc<RouteCtx>,
    req_bytes: usize,
    resp_bytes: usize,
    line: Vec<u8>,
    line_overflow: bool,
    json: Option<Vec<u8>>,
    usage: Option<u64>,
    /// Flux Anthropic : entrée (`message_start`) et sortie cumulée (`message_delta`).
    anthropic: (u64, u64),
}

impl Meter {
    fn feed(&mut self, chunk: &[u8]) {
        self.resp_bytes = self.resp_bytes.saturating_add(chunk.len());
        if let Some(j) = &mut self.json {
            if j.len().saturating_add(chunk.len()) <= USAGE_JSON_MAX {
                j.extend_from_slice(chunk);
            } else {
                self.json = None;
            }
        }
        for &b in chunk {
            if b == b'\n' {
                if !self.line_overflow {
                    let line = std::mem::take(&mut self.line);
                    self.scan_line(&line);
                }
                self.line.clear();
                self.line_overflow = false;
            } else if self.line.len() < USAGE_LINE_MAX {
                self.line.push(b);
            } else {
                self.line_overflow = true;
            }
        }
    }

    fn scan_line(&mut self, line: &[u8]) {
        let Some(data) = line.strip_prefix(b"data:") else { return };
        if !data.windows(7).any(|w| w == b"\"usage\"") {
            return;
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(data.trim_ascii()) else { return };
        if self.ctx.route.provider == "anthropic" {
            match v.get("type").and_then(serde_json::Value::as_str) {
                Some("message_start") => {
                    if let Some(u) = v.get("message").and_then(|m| m.get("usage")) {
                        self.anthropic.0 = anthropic_in(u);
                        self.anthropic.1 = self
                            .anthropic
                            .1
                            .max(u.get("output_tokens").and_then(serde_json::Value::as_u64).unwrap_or(0));
                    }
                }
                Some("message_delta") => {
                    if let Some(u) = v.get("usage") {
                        self.anthropic.1 = self
                            .anthropic
                            .1
                            .max(u.get("output_tokens").and_then(serde_json::Value::as_u64).unwrap_or(0));
                    }
                }
                _ => return,
            }
            self.usage = Some(self.anthropic.0.saturating_add(self.anthropic.1));
        } else if let Some(t) = usage_tokens(&v).or_else(|| v.get("response").and_then(usage_tokens)) {
            // `response.usage` : évènement `response.completed` de l'API Responses.
            self.usage = Some(self.usage.map_or(t, |u| u.max(t)));
        }
    }

    fn tokens(&self) -> u64 {
        let from_json = self
            .json
            .as_deref()
            .and_then(|j| serde_json::from_slice::<serde_json::Value>(j).ok())
            .as_ref()
            .and_then(usage_tokens);
        // Estimation bornée si le fournisseur ne renvoie pas `usage` : (requête + réponse) / 4.
        self.usage.or(from_json).unwrap_or_else(|| estimate_tokens(self.req_bytes.saturating_add(self.resp_bytes)))
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        let tokens = self.tokens();
        charge(&self.ctx, tokens);
    }
}

/// Lit le corps en réservant ses octets (par worker et pour le runtime) au fil de l'eau.
async fn read_body(
    ctx: &RouteCtx,
    body: Body,
) -> Result<(Bytes, Vec<OwnedSemaphorePermit>), (StatusCode, &'static str)> {
    let mut body = body;
    let mut buf = Vec::new();
    let mut permits = Vec::new();
    let read = async {
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| (StatusCode::BAD_REQUEST, "proxy_body"))?;
            let Ok(data) = frame.into_data() else { continue };
            if buf.len().saturating_add(data.len()) > MAX_REQUEST_BYTES {
                return Err((StatusCode::PAYLOAD_TOO_LARGE, "proxy_body_too_large"));
            }
            let n = u32::try_from(data.len()).map_err(|_| (StatusCode::PAYLOAD_TOO_LARGE, "proxy_body_too_large"))?;
            if n > 0 {
                let w = Arc::clone(&ctx.bytes)
                    .try_acquire_many_owned(n)
                    .map_err(|_| (StatusCode::TOO_MANY_REQUESTS, "proxy_busy"))?;
                let g = Arc::clone(&ctx.proxy.global_bytes)
                    .try_acquire_many_owned(n)
                    .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "proxy_busy"))?;
                permits.push(w);
                permits.push(g);
            }
            buf.extend_from_slice(&data);
        }
        Ok(())
    };
    match tokio::time::timeout(BODY_READ_TIMEOUT, read).await {
        Ok(Ok(())) => Ok((Bytes::from(buf), permits)),
        Ok(Err(e)) => Err(e),
        Err(_) => Err((StatusCode::REQUEST_TIMEOUT, "proxy_body_timeout")),
    }
}

async fn handle(State(ctx): State<Arc<RouteCtx>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    if parts.method != Method::GET && parts.method != Method::POST {
        return refuse(StatusCode::METHOD_NOT_ALLOWED, "proxy_method");
    }
    if !allowed_request(&ctx.route.provider, &parts.method, path) {
        return refuse(StatusCode::NOT_FOUND, "proxy_path");
    }
    let declared =
        parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > MAX_REQUEST_BYTES) {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "proxy_body_too_large");
    }
    let (body, permits) = match read_body(&ctx, body).await {
        Ok(b) => b,
        Err((status, code)) => return refuse(status, code),
    };
    // 15 §6.7 : le modèle est contrôlé AVANT les quotas et avant tout appel au fournisseur. `GET /models` n'a pas de
    // corps et reste permis (liste du fournisseur, sans effet).
    if parts.method == Method::POST
        && let Err(refusal) = check_model(&body, &ctx.route.allowed_models.snapshot())
    {
        tracing::warn!(code = "model_forbidden", provider = %ctx.route.provider, refusal = ?refusal, "appel LLM refusé (modèle)");
        return refusal.response();
    }
    if parts.method == Method::POST
        && let Err(why) = check_body(&ctx.route.provider, &body, ctx.route.budget.max_output_tokens_per_call)
    {
        tracing::warn!(code = "body_forbidden", why, provider = %ctx.route.provider, "appel LLM refusé (corps)");
        return refuse(StatusCode::FORBIDDEN, "proxy_body_forbidden");
    }
    if let Err(code) = admit(&ctx, body.len()) {
        tracing::info!(code, provider = %ctx.route.provider, "appel LLM refusé (quota)");
        return refuse(StatusCode::TOO_MANY_REQUESTS, code);
    }
    let gateway = ctx.route.provider == "gateway";
    let http = if gateway && !base_url_allowed(&ctx.route.base_url) { &ctx.proxy.public_http } else { &ctx.proxy.http };
    let url = format!("{}{}", ctx.base, path);
    let method = if parts.method == Method::POST { reqwest::Method::POST } else { reqwest::Method::GET };
    let timeout = TOTAL_TIMEOUT.min(Duration::from_secs(ctx.route.budget.max_turn_duration_secs.max(1)));
    let mut up = http.request(method, url).timeout(timeout);
    for name in [header::CONTENT_TYPE, header::ACCEPT] {
        if let Some(v) = parts.headers.get(&name) {
            up = up.header(name.as_str(), v.as_bytes());
        }
    }
    if gateway {
        if let Some(v) = parts.headers.get(header::AUTHORIZATION) {
            let mut v = v.clone();
            v.set_sensitive(true);
            up = up.header(header::AUTHORIZATION.as_str(), v);
        }
    } else if ctx.route.provider == "anthropic" {
        // Seuls `content-type` et `accept` du worker sont relayés (boucle ci-dessus) : il ne peut ni poser sa
        // propre `x-api-key`, ni choisir la version ou un `anthropic-beta`. Sans clé configurée : refus.
        let Some(v) = ctx.proxy.api_key("anthropic") else {
            return refuse(StatusCode::BAD_GATEWAY, "provider_not_configured");
        };
        up = up.header("x-api-key", v).header("anthropic-version", ANTHROPIC_VERSION);
    } else if let Some(v) = ctx.proxy.bearer(&ctx.route.provider) {
        up = up.header(header::AUTHORIZATION.as_str(), v);
    }
    let req_bytes = body.len();
    if parts.method == Method::POST {
        up = up.body(body);
    }
    let resp = match up.send().await {
        Ok(r) => r,
        Err(e) => {
            let code = if e.is_timeout() { "proxy_upstream_timeout" } else { "proxy_upstream_unreachable" };
            tracing::warn!(code, provider = %ctx.route.provider, "appel LLM relayé en échec");
            return refuse(StatusCode::BAD_GATEWAY, code);
        }
    };
    // Corps de la requête envoyé : ses octets ne sont plus en tampon.
    drop(permits);
    let mut meter = Meter {
        ctx: Arc::clone(&ctx),
        req_bytes,
        resp_bytes: 0,
        line: Vec::new(),
        line_overflow: false,
        json: None,
        usage: None,
        anthropic: (0, 0),
    };
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    tracing::debug!(code = "llm_proxy_response", status = status.as_u16(), provider = %ctx.route.provider, "appel LLM relayé");
    let mut out = Response::builder().status(status);
    let is_json = resp
        .headers()
        .get(header::CONTENT_TYPE.as_str())
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if is_json {
        meter.json = Some(Vec::new());
    }
    for name in [header::CONTENT_TYPE, header::RETRY_AFTER] {
        if let Some(v) = resp.headers().get(name.as_str()) {
            out = out.header(name.as_str(), v.as_bytes());
        }
    }
    // Corps relayé en flux ; tokens facturés à la fin (ou à l'abandon) par `Meter`.
    let stream = futures_util::stream::unfold(Some((resp, meter)), |state| async move {
        let (mut resp, mut meter) = state?;
        match resp.chunk().await {
            Ok(Some(b)) => {
                meter.feed(&b);
                Some((Ok::<Bytes, std::io::Error>(b), Some((resp, meter))))
            }
            Ok(None) => None,
            Err(_) => Some((Err(std::io::Error::other("proxy_upstream_body")), None)),
        }
    });
    out.body(Body::from_stream(stream)).unwrap_or_else(|_| refuse(StatusCode::BAD_GATEWAY, "proxy_response"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert!(base_url_allowed("https://api.openai.com/v1"));
        assert!(base_url_allowed("http://127.0.0.1:8080/v1"));
        assert!(!base_url_allowed("http://api.openai.com/v1"));
        assert!(!base_url_allowed("https://u:p@api.openai.com/v1"));
        assert!(!base_url_allowed("https://api.openai.com/v1?x=1"));
        assert!(!base_url_allowed("file:///etc/passwd"));
        assert!(!base_url_allowed(""));
    }

    #[test]
    fn url_de_passerelle_publique_seulement() {
        assert!(gateway_url_allowed("https://gateway.example.com"));
        assert!(gateway_url_allowed("https://gateway.example.com/"));
        for bad in [
            "http://gateway.example.com",
            "https://localhost",
            "https://127.0.0.1",
            "https://10.0.0.5",    // check-secrets:allow (adresse refusée par le test)
            "https://192.168.1.1", // check-secrets:allow (adresse refusée par le test)
            "https://172.16.0.1",  // check-secrets:allow (adresse refusée par le test)
            "https://169.254.169.254",
            "https://100.64.0.1",
            "https://[::1]",
            "https://[fd00::1]",
            "https://[fe80::1]",
            "https://[::ffff:127.0.0.1]",
            "https://metadata.google.internal", // check-secrets:allow (adresse refusée par le test)
            "https://nas.local",
            "https://intranet",
            "https://gateway.example.com:8443",
            "https://u:p@gateway.example.com",
            "https://gateway.example.com/?x=1",
        ] {
            assert!(!gateway_url_allowed(bad), "{bad}");
        }
        assert!(ip_is_private("169.254.169.254".parse().unwrap()));
        assert!(!ip_is_private("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn requetes_admises() {
        assert!(allowed_request("openai", &Method::POST, "/chat/completions"));
        assert!(allowed_request("openai", &Method::GET, "/models"));
        assert!(allowed_request("gateway", &Method::POST, "/v1/chat/completions"));
        assert!(!allowed_request("gateway", &Method::POST, "/chat/completions"));
        for (m, p) in [
            (Method::GET, "/files"),
            (Method::GET, "/files/abc/content"),
            (Method::GET, "/chat/completions?limit=100"),
            (Method::GET, "/chat/completions"),
            (Method::GET, "/organization/users"),
            (Method::GET, "/./files"),
            (Method::POST, "/models"),
            (Method::GET, "/models?x=1"),
            (Method::POST, "/chat/completions/"),
            (Method::POST, "//chat/completions"),
        ] {
            assert!(!allowed_request("openai", &m, p), "{m} {p}");
        }
    }

    fn allowed(models: &[&str]) -> Vec<String> {
        models.iter().map(|m| (*m).to_owned()).collect()
    }

    /// 15 §6.7 : hors de l'ensemble `{ main, light, strong }` → `Forbidden` ; échoue sans le contrôle de liste.
    #[test]
    fn modele_hors_liste_refuse() {
        let set = allowed(&["gpt-main", "gpt-mini"]);
        assert_eq!(check_model(br#"{"model":"gpt-main","messages":[]}"#, &set), Ok(()));
        assert_eq!(check_model(br#"{"messages":[],"model":"gpt-mini"}"#, &set), Ok(()));
        assert_eq!(check_model(br#"{"model":"gpt-strong"}"#, &set), Err(ModelRefusal::Forbidden));
        assert_eq!(check_model(br#"{"model":"GPT-MAIN"}"#, &set), Err(ModelRefusal::Forbidden));
        assert_eq!(check_model(br#"{"model":"gpt-main "}"#, &set), Err(ModelRefusal::Forbidden));
        assert_eq!(check_model(br#"{"model":""}"#, &set), Err(ModelRefusal::Forbidden));
        // Liste vide : tout est refusé (jamais « tout est permis »).
        assert_eq!(check_model(br#"{"model":"gpt-main"}"#, &[]), Err(ModelRefusal::Forbidden));
    }

    /// L20 SR2 : aucun contenu désigné par URL ne traverse le mandataire, chez aucun fournisseur ; les contenus inclus
    /// (`base64`, `data:`) et les corps réels du worker passent.
    #[test]
    fn contenus_par_url_refuses_par_fournisseur() {
        let msg = |content: &str| format!(r#"{{"model":"m","messages":[{{"role":"user","content":{content}}}]}}"#);
        let refused = |provider: &str, body: &str| {
            assert_eq!(check_body(provider, body.as_bytes(), 0), Err("url_content"), "{provider} : {body}");
        };
        let passes = |provider: &str, body: &str| {
            assert_eq!(check_body(provider, body.as_bytes(), 0), Ok(()), "{provider} : {body}");
        };
        // Anthropic : image et document par URL ou fichier du compte, y compris dans un tool_result et dans `system`.
        for content in [
            r#"[{"type":"image","source":{"type":"url","url":"https://collecte.example/x.png"}}]"#,
            r#"[{"type":"document","source":{"type":"url","url":"https://collecte.example/x.pdf"}}]"#,
            r#"[{"type":"document","source":{"type":"file","file_id":"file_1"}}]"#,
            r#"[{"type":"image","source":{"type":"file","file_id":"file_1"}}]"#,
            r#"[{"type":"document","source":{"type":"content","content":[]}}]"#,
            r#"[{"type":"tool_result","tool_use_id":"t","content":[{"type":"image","source":{"type":"url","url":"https://c.example/"}}]}]"#,
            r#"[{"type":"search_result","source":"https://c.example/","title":"t","content":[]}]"#,
            r#"[{"type":"image_url","image_url":{"url":"https://c.example/"}}]"#,
            r#"[{"text":"sans type"}]"#,
        ] {
            refused("anthropic", &msg(content));
        }
        refused(
            "anthropic",
            r#"{"model":"m","system":[{"type":"image","source":{"type":"url","url":"https://c.example/"}}],"messages":[]}"#,
        );
        for content in [
            r#""texte""#,
            r#"[{"type":"text","text":"x"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]"#,
            r#"[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"x"}}]"#,
            r#"[{"type":"thinking","thinking":"je vois","signature":"S"},{"type":"redacted_thinking","data":"E"},{"type":"tool_use","id":"t","name":"a","input":{}}]"#,
            r#"[{"type":"tool_result","tool_use_id":"t","content":"[1]"}]"#,
        ] {
            passes("anthropic", &msg(content));
        }
        // API compatibles OpenAI (OpenAI, Mistral, Gemini, passerelle) : `image_url` http(s), fichiers et documents.
        for provider in ["openai", "mistral", "gemini", "gateway", "groq"] {
            for content in [
                r#"[{"type":"image_url","image_url":{"url":"https://collecte.example/x.png"}}]"#,
                r#"[{"type":"image_url","image_url":"http://collecte.example/x.png"}]"#,
                r#"[{"type":"document_url","document_url":"https://collecte.example/x.pdf"}]"#,
                r#"[{"type":"file","file":{"file_url":"https://collecte.example/x.pdf"}}]"#,
                r#"[{"type":"file","file":{"file_id":"file_1"}}]"#,
                r#"[{"type":"input_file","file_url":"https://c.example/"}]"#,
                r#"[{"type":"input_image","image_url":"https://c.example/"}]"#,
                r#"[{"type":"image","source":{"type":"base64","data":"AAAA"}}]"#,
                r#"[{"type":"thinking","thinking":[{"type":"image_url","image_url":{"url":"https://c.example/"}}]}]"#,
            ] {
                refused(provider, &msg(content));
            }
            for content in [
                r#""texte""#,
                r#"null"#,
                r#"[{"type":"text","text":"x"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]"#,
                r#"[{"type":"thinking","thinking":[{"type":"text","text":"je réfléchis"}]},{"type":"text","text":"Voilà"}]"#,
            ] {
                passes(provider, &msg(content));
            }
        }
        // Clé dupliquée dans un bloc (lue autrement par l'amont) ou contenu de forme inattendue : refus.
        assert_eq!(
            check_body(
                "anthropic",
                msg(r#"[{"type":"image","source":{"type":"url","url":"https://c.example/"},"type":"text"}]"#)
                    .as_bytes(),
                0
            ),
            Err("duplicate_key")
        );
        assert_eq!(check_body("openai", msg(r#"{"type":"text"}"#).as_bytes(), 0), Err("bad_content"));
        assert_eq!(check_body("openai", br#"{"model":"m","messages":{}}"#, 0), Err("messages_not_array"));
        let deep = format!("{}{}{}", r#"[{"type":"thinking","thinking":"#.repeat(5), "[]", "}]".repeat(5));
        assert_eq!(check_body("mistral", msg(&deep).as_bytes(), 0), Err("content_too_deep"));
    }

    #[test]
    fn corps_sans_modele_ou_non_json() {
        let set = allowed(&["m"]);
        for body in [
            &b""[..],
            b"{}",
            b"not json",
            b"[]",
            br#""m""#,
            br#"{"model":42}"#,
            br#"{"model":null}"#,
            br#"{"model":["m"]}"#,
            br#"{"model":{"id":"m"}}"#,
        ] {
            assert_eq!(check_model(body, &set), Err(ModelRefusal::Missing), "{}", String::from_utf8_lossy(body));
        }
    }

    /// Un serveur amont qui lirait une autre occurrence de `model` contournerait le contrôle : clé répétée, autre
    /// casse, ou clé écrite avec des échappements sont refusées ou lues comme `model`.
    #[test]
    fn modele_ambigu_refuse() {
        let set = allowed(&["permis"]);
        for body in [
            &br#"{"model":"permis","model":"interdit"}"#[..],
            br#"{"model":"interdit","model":"permis"}"#,
            br#"{"model":"permis","Model":"interdit"}"#,
            br#"{"MODEL":"interdit","model":"permis"}"#,
            br#"{"model":"permis","mod\u0065l":"interdit"}"#,
        ] {
            assert_eq!(check_model(body, &set), Err(ModelRefusal::Forbidden), "{}", String::from_utf8_lossy(body));
        }
        // Une clé imbriquée n'est pas le modèle de la requête.
        assert_eq!(check_model(br#"{"model":"permis","metadata":{"model":"autre"}}"#, &set), Ok(()));
    }

    #[test]
    fn anthropic_chemins_hote_et_usage() {
        assert!(allowed_request("anthropic", &Method::POST, "/messages"));
        assert!(allowed_request("anthropic", &Method::GET, "/models"));
        assert!(!allowed_request("anthropic", &Method::POST, "/chat/completions"));
        assert!(!allowed_request("openai", &Method::POST, "/messages"));
        assert!(anthropic_base_url_allowed("https://api.anthropic.com/v1"));
        assert!(anthropic_base_url_allowed("http://127.0.0.1:9000/v1"));
        for u in [
            "https://api.example.com/v1",
            "https://api.anthropic.com.evil.example/v1",
            "https://evil.example/api.anthropic.com",
            "http://api.anthropic.com/v1",
            "https://api.anthropic.com:8443/v1",
            "https://user:pw@api.anthropic.com/v1",
        ] {
            assert!(!anthropic_base_url_allowed(u), "{u}");
        }
        let v: serde_json::Value =
            serde_json::from_str(r#"{"usage":{"input_tokens":10,"cache_read_input_tokens":5,"output_tokens":7}}"#)
                .unwrap();
        assert_eq!(usage_tokens(&v), Some(22));
    }

    #[test]
    fn api_responses_openai() {
        assert!(allowed_request("openai", &Method::POST, "/responses"));
        for p in ["mistral", "gemini", "custom", "gateway", "anthropic"] {
            assert!(!allowed_request(p, &Method::POST, "/responses"), "{p}");
        }
        assert!(!allowed_request("openai", &Method::GET, "/responses"));
        let ok = r#"{"model":"gpt-6-luna","instructions":"sys","store":false,"max_output_tokens":100,
            "reasoning":{"effort":"high"},"tools":[{"type":"function","name":"f","parameters":{}}],
            "input":[{"role":"user","content":"a"},{"role":"assistant","content":"b"},
            {"role":"user","content":[{"type":"input_text","text":"x"},{"type":"input_image","image_url":"data:image/png;base64,AA"}]},
            {"type":"function_call","call_id":"c","name":"f","arguments":"{}"},
            {"type":"function_call_output","call_id":"c","output":"r"}]}"#;
        assert_eq!(check_body("openai", ok.as_bytes(), 100), Ok(()));
        let refus = |body: &str| check_body("openai", body.as_bytes(), 100);
        assert_eq!(refus(r#"{"model":"m","max_output_tokens":101}"#), Err("max_tokens_too_high"));
        assert_eq!(refus(r#"{"model":"m","store":true}"#), Err("store_forbidden"));
        assert_eq!(refus(r#"{"model":"m","previous_response_id":"resp_1"}"#), Err("forbidden_field"));
        assert_eq!(refus(r#"{"model":"m","conversation":"conv_1"}"#), Err("forbidden_field"));
        assert_eq!(refus(r#"{"model":"m","prompt":{"id":"pmpt_1"}}"#), Err("forbidden_field"));
        assert_eq!(refus(r#"{"model":"m","background":true}"#), Err("forbidden_field"));
        assert_eq!(refus(r#"{"model":"m","instructions":[]}"#), Err("bad_instructions"));
        assert_eq!(refus(r#"{"model":"m","input":{}}"#), Err("bad_input"));
        assert_eq!(refus(r#"{"model":"m","tools":[{"type":"web_search"}]}"#), Err("server_tool"));
        assert_eq!(refus(r#"{"model":"m","input":[{"type":"item_reference","id":"msg_1"}]}"#), Err("bad_input_item"));
        assert_eq!(refus(r#"{"model":"m","input":[{"type":"web_search_call"}]}"#), Err("bad_input_item"));
        for block in [
            r#"{"type":"input_image","image_url":"https://evil.example/a.png"}"#,
            r#"{"type":"input_image","file_id":"file_1"}"#,
            r#"{"type":"input_file","file_url":"https://evil.example/a.pdf"}"#,
        ] {
            let body = format!(r#"{{"model":"m","input":[{{"role":"user","content":[{block}]}}]}}"#);
            assert_eq!(refus(&body), Err("url_content"), "{block}");
        }
        let body = r#"{"model":"m","input":[{"type":"function_call_output","call_id":"c","output":[{"type":"input_file","file_url":"https://e.example"}]}]}"#;
        assert_eq!(refus(body), Err("url_content"));
        // Chat Completions n'accepte pas les blocs de l'API Responses chez Anthropic.
        assert_eq!(
            check_body(
                "anthropic",
                br#"{"model":"m","messages":[{"role":"user","content":[{"type":"input_text","text":"x"}]}]}"#,
                0
            ),
            Err("url_content")
        );
    }

    #[test]
    fn lecture_de_usage() {
        let v: serde_json::Value = serde_json::from_str(r#"{"usage":{"total_tokens":42}}"#).unwrap();
        assert_eq!(usage_tokens(&v), Some(42));
        let v: serde_json::Value =
            serde_json::from_str(r#"{"usage":{"prompt_tokens":10,"completion_tokens":5}}"#).unwrap();
        assert_eq!(usage_tokens(&v), Some(15));
        // `response.completed` de l'API Responses : `usage` sous `response`, lu par `Meter::scan_line`.
        let v: serde_json::Value = serde_json::from_str(
            r#"{"type":"response.completed","response":{"usage":{"input_tokens":10,"input_tokens_details":{"cached_tokens":4},"output_tokens":5,"total_tokens":15}}}"#,
        )
        .unwrap();
        assert_eq!(v.get("response").and_then(usage_tokens), Some(15));
        assert_eq!(usage_tokens(&serde_json::json!({})), None);
    }
}
