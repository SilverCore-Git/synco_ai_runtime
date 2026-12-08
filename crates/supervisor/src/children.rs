//! Sous-agents, côté superviseur (docs/plan/15 §2, 06 §3.4, §4.4, 08 §5.1, 09 §2, 10 §5 ; L17-sub-rt-1).
//!
//! Un enfant est un **worker distinct** lancé par le superviseur sur la demande `child_spawn` d'un parent, dans le même
//! bac à sable que les autres (cgroup frère serré, 10 §5). Les droits de l'enfant sont **choisis ici**, jamais par le
//! modèle ni par le worker parent :
//!
//! - **clés** : `clés(parent) ∩ clés(refs)` lues dans la délégation du propriétaire, jamais `CK`, `MK` ni clé créée
//!   (règle 2) ; aucune pour `web` et `analyst` ;
//! - **outils** : `outils(parent) ∩ profil`, exclusions de la règle 1, seulement les outils de politique effective
//!   `auto`, jamais un outil sensible (G1) ;
//! - **règle des deux** (G2) : jamais à la fois une clé et le socket `web` ([`two_rule`]) ;
//! - **routes** : liste fermée de 06 §4.4 ([`route_verdict`]), tout le reste tue l'enfant (`child_route_forbidden`) ;
//!   les messages `sign_message`, `need_key`, `status`, `child_spawn`… et toute trame `0x02` aussi (`child_forbidden`) ;
//! - **plafonds** (G3, G4) : profondeur 1, 3 enfants simultanés par conversation (le 4ᵉ attend), 8 par tour,
//!   la moitié au plus des places du runtime, file équitable par utilisateur ([`pick_next`]), 15 appels, 600 s,
//!   10 outils `auto`, 256 Mio / 32 processus / 1 CPU ;
//! - **budget** (G5) : le compteur de tokens de la conversation du parent est partagé avec ses enfants au
//!   mandataire, plus 100 000 tokens par enfant ; un compteur épuisé arrête l'enfant (`budget_exceeded`) ;
//! - **modèle** (15 §6.6, §6.7) : palier du routeur du superviseur, ou autre fournisseur ou modèle seulement si une
//!   autorisation de l'utilisateur est **lue dans l'API** (`model_grant_required` sinon ; `once` consommé une fois) ;
//! - **reprise** (G6) : rien n'est jamais relancé ; un enfant ne survit pas à son parent.
//!
//! Rien de ce module n'écrit sur disque ; le texte des enfants ne passe que dans les pipes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use runtime_protocol::api::{LlmPolicy, ModelGrantsResponse};
use runtime_protocol::pipe::{
    self, ChildEventMsg, ChildInit, ChildOutputKind, ChildProfile, ChildSpawnMsg, Frame, HttpMethod, Init, KeyEntry,
    KeyKind, LlmConfig, SignedRequest, SignedResponse, SupervisorMsg, ToolPolicy, WorkerMsg, WorkerRole,
};
use serde_json::{Value, json};
use synco_ai_runtime_worker::model_router::{self, Difficulty, Profile, RouteInput, Tier, TierModels, Usage};
use synco_ai_runtime_worker::tools::{ToolSpec, effective_policy, parse_manifest};
use synco_e2ee::encoding::{b64, from_b64};
use tokio::sync::{mpsc, watch};

use crate::api::{ApiError, Method};
use crate::clock::now_secs;
use crate::launcher::{LlmBudget, LlmRoute, ModelSet, ResourceLimits, TokenMeter, WorkerSpec};
use crate::ratelimit::TokenBucket;
use crate::runtime::Runtime;
use crate::state::ToWorker;

// ---------------------------------------------------------------------------
// Plafonds (15 §2.5, 09 §2)
// ---------------------------------------------------------------------------

/// Enfants simultanés par conversation (le suivant attend dans la file).
pub const MAX_CONCURRENT_PER_PARENT: usize = 3;
/// Enfants par tour au plus (borne du runtime de `maxSubagentsPerTurn`).
pub const MAX_PER_TURN: u64 = 8;
/// Appels au fournisseur par enfant.
pub const CHILD_MAX_STEPS: u64 = 15;
/// Tokens par enfant (en plus du budget partagé de la conversation).
pub const CHILD_MAX_TOKENS: u64 = 100_000;
/// Outils `auto` mutants exécutés par enfant.
pub const CHILD_MAX_ACTIONS: u64 = 10;
/// Durée d'un enfant (s).
pub const CHILD_MAX_SECS: u64 = 600;
/// Résultat d'un enfant (octets de texte).
pub const MAX_RESULT_BYTES: usize = 16 * 1024;
/// Actions proposées par un enfant.
pub const MAX_PROPOSALS: usize = 20;
/// Taille des actions proposées (JSON).
pub const MAX_PROPOSALS_BYTES: usize = 64 * 1024;
/// `memory.max` d'un enfant.
pub const CHILD_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// `pids.max` d'un enfant.
pub const CHILD_PIDS: u64 = 32;
/// `cpu.max` d'un enfant (pour cent d'un cœur).
pub const CHILD_CPU_PERCENT: u64 = 100;
/// Ressources par enfant (15 §3.2 : 20 par conversation).
pub const MAX_REFS: usize = 20;
/// Titre (caractères).
pub const MAX_TITLE_CHARS: usize = 80;
/// Sous-tâche (caractères).
pub const MAX_TASK_CHARS: usize = 4_000;
/// Texte fourni à un `analyst` (octets).
pub const MAX_INPUT_BYTES: usize = 32 * 1024;
/// Texte d'un `delta` relayé au parent (octets).
const MAX_DELTA_BYTES: usize = 8 * 1024;
/// Relecture de l'accord réutilisable (`conversation`, `always`) d'un enfant lancé sur un autre modèle.
const GRANT_RECHECK: Duration = Duration::from_secs(60);
/// Délai laissé à un enfant pour quitter après son résultat final.
const AFTER_FINAL: Duration = Duration::from_secs(5);
/// `signed_request` d'un enfant : débit et rafale.
const CHILD_REQUESTS_PER_SEC: u32 = 5;
const CHILD_REQUESTS_BURST: u32 = 20;
/// Requêtes relayées en vol par enfant.
const CHILD_IN_FLIGHT: usize = 2;
/// Attente au plus pour remettre un évènement terminal (`done`, `failed`) au parent dont le canal est plein.
const TERMINAL_SEND: Duration = Duration::from_secs(30);

/// Outils jamais remis à un enfant (15 §2.4 règle 1) : profondeur 1, interactifs, propres au parent, d'appareil.
/// `find_tools` reste permis (15 §2.4 règle 1), sa réponse bornée au sous-ensemble de l'enfant
/// ([`filter_found_tools`]).
pub const EXCLUDED_TOOLS: [&str; 11] = [
    "spawn_subagent",
    "ask_question",
    "request_image_upload",
    "request_model_access",
    "update_steps",
    "send_file",
    "propose_memory",
    "propose_actions",
    "create_file",
    "create_folder",
    "create_thread",
];
/// Recherche d'outils (L14 §6.2).
pub const FIND_TOOLS: &str = "find_tools";
/// Outils web (profil `web` seulement).
pub const WEB_TOOLS: [&str; 2] = ["web_search", "web_fetch"];

// ---------------------------------------------------------------------------
// Validation de la demande
// ---------------------------------------------------------------------------

/// Ressources d'un enfant, triées par genre (seuls `thread:` et `space:` ouvrent des clés).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refs {
    /// Salons.
    pub threads: HashSet<String>,
    /// Espaces.
    pub spaces: HashSet<String>,
    /// Toutes, telles que demandées (`kind:id`).
    pub all: Vec<String>,
}

fn child_id_ok(id: &str) -> bool {
    (1..=16).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Contrôle de forme de `child_spawn` (06 §4) ; `Err(code)` : refus sans lancement.
pub fn validate_spawn(m: &ChildSpawnMsg) -> Result<Refs, &'static str> {
    let call_ok = !m.parent_tool_call_id.is_empty()
        && m.parent_tool_call_id.len() <= 128
        && m.parent_tool_call_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b));
    if !child_id_ok(&m.child_id) || !call_ok {
        return Err("invalid_child_spawn");
    }
    if m.title.chars().count() > MAX_TITLE_CHARS || m.task.is_empty() || m.task.chars().count() > MAX_TASK_CHARS {
        return Err("invalid_child_spawn");
    }
    if m.difficulty.as_deref().is_some_and(|d| !matches!(d, "low" | "medium" | "high")) {
        return Err("invalid_child_spawn");
    }
    match (&m.input, m.profile) {
        (Some(i), ChildProfile::Analyst) if i.len() <= MAX_INPUT_BYTES => {}
        (Some(_), _) => return Err("invalid_child_spawn"),
        (None, _) => {}
    }
    if m.refs.len() > MAX_REFS {
        return Err("invalid_child_spawn");
    }
    let mut refs = Refs::default();
    for r in &m.refs {
        let (kind, id) = r.split_once(':').ok_or("invalid_child_spawn")?;
        if !runtime_protocol::ids::is_identifier(id) || !kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return Err("invalid_child_spawn");
        }
        match kind {
            "thread" => {
                refs.threads.insert(id.to_owned());
            }
            "space" => {
                refs.spaces.insert(id.to_owned());
            }
            // Un MP n'est jamais une référence lue par le runtime (15 §3.5).
            "dm" | "support" => return Err("invalid_child_spawn"),
            _ => {}
        }
        if !refs.all.contains(r) {
            refs.all.push(r.clone());
        }
    }
    if let Some(model) = &m.model
        && (model.provider.is_empty()
            || model.provider.len() > 64
            || model.model_id.is_empty()
            || model.model_id.len() > 512)
    {
        return Err("invalid_child_spawn");
    }
    Ok(refs)
}

// ---------------------------------------------------------------------------
// Clés, outils, règle des deux (15 §2.4)
// ---------------------------------------------------------------------------

/// Clés à remettre à un enfant parmi les identités détenues par la délégation du propriétaire (règle 2) : `thread`
/// et `space` **des `refs`** seulement, toutes versions ; jamais `conv` (`CK`) ni autre genre (`MK`, secret LLM).
/// Un profil autre que `synco`, ou un enfant sans `refs`, n'a aucune clé.
#[must_use]
pub fn child_key_ids(held: &[crate::vault::KeyId], profile: ChildProfile, refs: &Refs) -> Vec<crate::vault::KeyId> {
    if profile != ChildProfile::Synco {
        return Vec::new();
    }
    held.iter()
        .filter(|k| match k.kind {
            KeyKind::Thread => refs.threads.contains(&k.reference),
            KeyKind::Space => refs.spaces.contains(&k.reference),
            KeyKind::Conv | KeyKind::Memory | KeyKind::LlmCredential => false,
        })
        .cloned()
        .collect()
}

/// Outil remis à un enfant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildTool {
    /// Mutant (au manifeste) : compté dans les 10 outils `auto`.
    pub mutating: bool,
    /// Politique effective (toujours `auto`).
    pub policy: ToolPolicy,
}

/// `outils(enfant) ⊆ outils(parent) ∩ profil` (15 §2.4 règle 1, G1) depuis le manifeste servi au parent et la
/// politique de l'org. Quel que soit le profil, seulement des outils de politique effective **`auto`** (jamais
/// `ask`, même non mutant, ni `deny`, ni sensible). `synco` : outils Synco hors exclusions et hors web, non
/// interactifs, exécutables dans le runtime ; `web` : `web_search` / `web_fetch` en `auto` s'ils sont au manifeste
/// (`webAllowed`) et que le socket peut être monté ; `analyst` : aucun.
#[must_use]
pub fn child_tools(
    specs: &[ToolSpec],
    policy: &BTreeMap<String, ToolPolicy>,
    profile: ChildProfile,
    web_available: bool,
) -> BTreeMap<String, ChildTool> {
    let mut out = BTreeMap::new();
    for s in specs {
        let name = s.name.as_str();
        let eff = effective_policy(s, policy);
        // Seulement les outils de politique effective `auto`, jamais un outil sensible (12 §4.1) : un outil `ask`
        // (même non mutant, ou sensible ramené à `ask` par `effective_policy`) ou `deny` n'est jamais remis.
        let sensitive = s.sensitive && !s.sensitive_auto_allowed;
        if eff != ToolPolicy::Auto || sensitive || EXCLUDED_TOOLS.contains(&name) || s.interactive {
            continue;
        }
        let keep = match profile {
            ChildProfile::Analyst => false,
            ChildProfile::Web => web_available && WEB_TOOLS.contains(&name),
            ChildProfile::Synco => {
                let in_runtime = match s.runtime.as_deref() {
                    Some(r) => r != "device_only",
                    None => !synco_ai_runtime_worker::tools::UNAVAILABLE_IN_RUNTIME.contains(&name),
                };
                !WEB_TOOLS.contains(&name) && in_runtime
            }
        };
        if keep {
            out.insert(s.name.clone(), ChildTool { mutating: s.mutating, policy: eff });
        }
    }
    out
}

/// Règle des deux (G2, 10 §5) : refus de lancer un enfant dont le plan de montage lui donnerait à la fois une clé
/// E2EE et le socket `web` (`child_two_rule`).
pub fn two_rule(keys: &[KeyEntry], web: bool) -> Result<(), &'static str> {
    if web && !keys.is_empty() { Err("child_two_rule") } else { Ok(()) }
}

// ---------------------------------------------------------------------------
// Liste fermée des routes d'un enfant (06 §4.4)
// ---------------------------------------------------------------------------

/// Contexte de la liste fermée.
#[derive(Debug, Clone)]
pub struct RouteCtx {
    /// Conversation du parent.
    pub session_id: String,
    /// Profil.
    pub profile: ChildProfile,
    /// Ressources.
    pub refs: Refs,
    /// Outils remis.
    pub tools: BTreeMap<String, ChildTool>,
    /// Socket `cdn` monté.
    pub cdn: bool,
    /// Fournisseur de la route LLM de l'enfant.
    pub provider: String,
}

/// Décision sur une `signed_request` d'enfant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Manifeste (réponse filtrée au sous-ensemble de l'enfant).
    Manifest,
    /// Exécution d'un outil remis.
    Execute {
        /// Outil.
        name: String,
        /// Mutant (compté).
        mutating: bool,
    },
    /// Lecture des messages d'un salon des `refs`.
    ReadThread(String),
    /// Lecture d'un message (réponse admise seulement si son salon est dans les `refs`).
    ReadMessage,
    /// Ticket de téléchargement d'un fichier (réponse admise seulement si son espace est dans les `refs`).
    FileDownload,
    /// Index de recherche d'un espace des `refs`.
    ReadIndex(String),
    /// Ticket LLM de la passerelle.
    Ticket,
    /// Hors liste : l'enfant est tué.
    Forbidden,
}

/// Classe une requête d'enfant. Seules des formes **exactes** passent (chemin canonique, aucune variante de casse,
/// barre finale, segment vide ou `.`) : toute autre forme est refusée, ce qui ferme les variantes qu'Express
/// router-ait ailleurs. Jamais d'historique, de boîte, de statut, de bail, de plan, d'artefact, d'entrée de
/// délégation, d'écriture `e2ee`, d'annuaire des clés ni de mémoire.
#[must_use]
pub fn route_verdict(method: HttpMethod, path: &str, body: Option<&[u8]>, ctx: &RouteCtx) -> Verdict {
    let plain = !path.contains("..")
        && !path.contains("//")
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_:.?=&".contains(&b));
    let Some(rest) = path.strip_prefix("/api/runtime/v1/").filter(|_| plain) else { return Verdict::Forbidden };
    let (route, query) = rest.split_once('?').unwrap_or((rest, ""));
    let segs: Vec<&str> = route.split('/').collect();
    if segs.iter().any(|s| s.is_empty() || *s == ".") {
        return Verdict::Forbidden;
    }
    let synco = ctx.profile == ChildProfile::Synco;
    let id_ok = |s: &str| runtime_protocol::ids::is_identifier(s);
    let no_body = body.is_none_or(<[u8]>::is_empty);
    match (method, segs.as_slice()) {
        (HttpMethod::Get, ["conversations", sid, "tools"]) if *sid == ctx.session_id && query.is_empty() && no_body => {
            Verdict::Manifest
        }
        (HttpMethod::Post, ["conversations", sid, "tools", name, "execute"])
            if *sid == ctx.session_id && query.is_empty() =>
        {
            let Some(tool) = ctx.tools.get(*name) else { return Verdict::Forbidden };
            // Corps de `execute_server` : `{ leaseEpoch, args }` seulement. Jamais `plan`, `argsRefs` (phase d'agent
            // du plan, réservée au parent, 12 §8.3) ni autre champ.
            let body_ok = body
                .and_then(|b| serde_json::from_slice::<Value>(b).ok())
                .and_then(|v| v.as_object().cloned())
                .is_some_and(|o| o.keys().all(|k| k == "leaseEpoch" || k == "args"));
            if body_ok {
                Verdict::Execute { name: (*name).to_owned(), mutating: tool.mutating }
            } else {
                Verdict::Forbidden
            }
        }
        (HttpMethod::Get, ["e2ee", "threads", id, "messages"]) if synco && id_ok(id) && no_body => {
            if ctx.refs.threads.contains(*id) { Verdict::ReadThread((*id).to_owned()) } else { Verdict::Forbidden }
        }
        (HttpMethod::Get, ["e2ee", "messages", id])
            if synco && id_ok(id) && no_body && !ctx.refs.threads.is_empty() =>
        {
            Verdict::ReadMessage
        }
        (HttpMethod::Post, ["e2ee", "files", id, "download"])
            if synco && ctx.cdn && id_ok(id) && query.is_empty() && !ctx.refs.spaces.is_empty() =>
        {
            Verdict::FileDownload
        }
        (HttpMethod::Get, ["e2ee", "search-index", "workspace", id])
            if synco && id_ok(id) && query.is_empty() && no_body =>
        {
            if ctx.refs.spaces.contains(*id) {
                Verdict::ReadIndex((*id).to_owned())
            } else {
                Verdict::Forbidden
            }
        }
        (HttpMethod::Post, ["tickets", "llm"]) if ctx.provider == "gateway" && query.is_empty() => Verdict::Ticket,
        _ => Verdict::Forbidden,
    }
}

/// Manifeste servi à un enfant : seulement ses outils (ancien format tableau ou `{ version, tools }`).
#[must_use]
pub fn filter_manifest(body: &[u8], tools: &BTreeMap<String, ChildTool>) -> Vec<u8> {
    let keep = |t: &Value| t.get("name").and_then(Value::as_str).is_some_and(|n| tools.contains_key(n));
    let v = serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
    let out = match v {
        Value::Array(a) => Value::Array(a.into_iter().filter(keep).collect()),
        Value::Object(mut o) => {
            let list =
                o.get("tools").and_then(Value::as_array).map(|a| a.iter().filter(|t| keep(t)).cloned().collect());
            o.insert("tools".into(), Value::Array(list.unwrap_or_default()));
            Value::Object(o)
        }
        _ => json!({ "tools": [] }),
    };
    out.to_string().into_bytes()
}

/// Réponse de `find_tools` servie à un enfant (`{ ok, data: { tools } }`) : seulement les outils qu'il a reçus (15 §2.4
/// règle 1, « borné au sous-ensemble de l'enfant ») ; forme inattendue → aucun outil. Une erreur (`ok: false`) passe.
#[must_use]
pub fn filter_found_tools(body: &[u8], tools: &BTreeMap<String, ChildTool>) -> Vec<u8> {
    let v = serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
    if v.get("ok") == Some(&Value::Bool(false)) {
        return body.to_vec();
    }
    let keep = |t: &&Value| t.get("name").and_then(Value::as_str).is_some_and(|n| tools.contains_key(n));
    let list: Vec<Value> = v
        .get("data")
        .and_then(|d| d.get("tools"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(keep).cloned().collect())
        .unwrap_or_default();
    json!({ "ok": true, "data": { "tools": list } }).to_string().into_bytes()
}

/// Réponse d'une lecture `ReadMessage` / `FileDownload` admise seulement si son salon ou son espace est couvert.
#[must_use]
pub fn response_covered(verdict: &Verdict, body: &[u8], refs: &Refs) -> bool {
    let v = serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
    match verdict {
        Verdict::ReadMessage => v
            .get("message")
            .and_then(|m| m.get("threadId"))
            .and_then(Value::as_str)
            .is_some_and(|t| refs.threads.contains(t)),
        Verdict::FileDownload => v.get("workspaceId").and_then(Value::as_str).is_some_and(|s| refs.spaces.contains(s)),
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// Résultat (15 §2.6)
// ---------------------------------------------------------------------------

/// Texte borné à `max` octets (coupé sur une frontière de caractère, avec mention).
#[must_use]
pub fn bound_text(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    const NOTE: &str = "\n[… résultat tronqué par le superviseur]";
    let mut end = max.saturating_sub(NOTE.len());
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    format!("{}{NOTE}", text.get(..end).unwrap_or_default())
}

/// Actions proposées : un tableau de 20 au plus, ≤ 64 Kio ; sinon refusées (`None`).
#[must_use]
pub fn bound_proposals(p: &Value) -> Option<Value> {
    let actions = p.as_array().or_else(|| p.get("actions").and_then(Value::as_array))?;
    (actions.len() <= MAX_PROPOSALS && p.to_string().len() <= MAX_PROPOSALS_BYTES).then(|| p.clone())
}

/// Répartit `metered` tokens (nouveaux tokens facturés par le **mandataire** depuis le dernier `usage`) entre entrée
/// et sortie, au prorata de ce que l'enfant déclare dans ses `metrics`. La déclaration ne fixe que la répartition,
/// jamais la somme : `prompt + completion == metered`, même si l'enfant ment (06 §3.4, 15 §6.8).
#[must_use]
pub fn split_usage(metered: u64, declared_prompt: u64, declared_completion: u64) -> (u64, u64) {
    let declared = u128::from(declared_prompt).saturating_add(u128::from(declared_completion));
    let completion = u128::from(metered)
        .saturating_mul(u128::from(declared_completion))
        .checked_div(declared)
        .and_then(|c| u64::try_from(c).ok())
        .unwrap_or(0)
        .min(metered);
    (metered.saturating_sub(completion), completion)
}

/// Suivi du `usage` d'un enfant : le compteur du mandataire fait foi.
#[derive(Debug, Default)]
struct UsageTrack {
    /// Tokens du compteur déjà signalés.
    reported: u64,
    /// Cumul déclaré par l'enfant (entrée, sortie) : répartition seulement.
    declared: (u64, u64),
    /// Cumul déclaré au dernier envoi.
    declared_reported: (u64, u64),
}

impl UsageTrack {
    /// `(entrée, sortie)` à signaler si le compteur a avancé.
    fn next(&mut self, meter: &TokenMeter) -> Option<(u64, u64)> {
        let total = meter.total();
        let metered = total.checked_sub(self.reported).filter(|d| *d > 0)?;
        let dp = self.declared.0.saturating_sub(self.declared_reported.0);
        let dc = self.declared.1.saturating_sub(self.declared_reported.1);
        self.reported = total;
        self.declared_reported = self.declared;
        Some(split_usage(metered, dp, dc))
    }
}

// ---------------------------------------------------------------------------
// File et places (15 §2.5)
// ---------------------------------------------------------------------------

/// Places des enfants : au plus la moitié des workers du runtime.
#[must_use]
pub const fn child_slots(max_workers: usize) -> usize {
    max_workers / 2
}

/// Un enfant peut-il démarrer maintenant ?
#[must_use]
pub const fn can_start(
    parent_running: usize,
    children_running: usize,
    parents_active: usize,
    max_workers: usize,
) -> bool {
    parent_running < MAX_CONCURRENT_PER_PARENT
        && children_running < child_slots(max_workers)
        && parents_active.saturating_add(children_running) < max_workers
}

/// Élément de la file vu par [`pick_next`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueKey {
    /// Utilisateur (tourniquet).
    pub user: String,
    /// Conversation (plafond de 3 par conversation).
    pub session: String,
}

/// Prochain élément à lancer, **équitable par utilisateur** (tourniquet) : les utilisateurs dans l'ordre de leur
/// première demande en file, en commençant après `last_user` ; pour chacun, sa première demande dont la conversation
/// a encore une place.
#[must_use]
pub fn pick_next(queue: &[QueueKey], running_of: &dyn Fn(&str) -> usize, last_user: Option<&str>) -> Option<usize> {
    let mut users: Vec<&str> = Vec::new();
    for q in queue {
        if !users.contains(&q.user.as_str()) {
            users.push(&q.user);
        }
    }
    if users.is_empty() {
        return None;
    }
    let start = last_user.and_then(|u| users.iter().position(|x| *x == u)).map_or(0, |i| i.saturating_add(1));
    users
        .iter()
        .cycle()
        .skip(start)
        .take(users.len())
        .find_map(|u| queue.iter().position(|q| q.user == *u && running_of(&q.session) < MAX_CONCURRENT_PER_PARENT))
}

// ---------------------------------------------------------------------------
// Accords de modèle (15 §6.6)
// ---------------------------------------------------------------------------

/// Accords utilisables pour exactement `(provider, model)`, ceux qui ne se consomment pas d'abord. Le filtre de l'API
/// n'est jamais cru : fournisseur, modèle **et portée** sont recomparés ici (échec fermé) : propriétaire égal à
/// `user` (absent = refusé), conversation égale à `session` pour `once` et `conversation`, aucune conversation pour
/// `always` (accord de l'utilisateur dans l'org, PC151).
#[must_use]
pub fn usable_grants(
    resp: &ModelGrantsResponse,
    session: &str,
    user: &str,
    provider: &str,
    model: &str,
) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = resp
        .grants
        .iter()
        .filter(|g| g.provider == provider && g.model_id == model)
        .filter(|g| g.user_id.as_deref() == Some(user))
        .filter(|g| match g.scope.as_str() {
            "always" => g.session_id.is_none(),
            _ => g.session_id.as_deref() == Some(session),
        })
        .filter(|g| matches!(g.scope.as_str(), "once" | "conversation" | "always"))
        .filter(|g| runtime_protocol::ids::is_identifier(&g.id))
        .map(|g| (g.id.clone(), g.scope == "once"))
        .collect();
    out.sort_by_key(|(_, once)| *once);
    out
}

/// Modèle de l'admin pour un fournisseur activé par l'org **et** configuré dans le runtime (15 §6.6 point 1).
fn model_listed(policy: Option<&LlmPolicy>, configured: bool, provider: &str, model: &str) -> bool {
    configured
        && !provider.starts_with("personal")
        && policy
            .and_then(|p| p.providers.iter().find(|x| x.id == provider))
            .is_some_and(|e| e.allowed_models().iter().any(|m| m == model))
}

/// Modèles encore servis à un enfant d'après la politique **courante** (15 §6.7, PC151) : ceux choisis au lancement
/// qui restent dans la liste de l'admin pour ce fournisseur ; pour un accord (`granted`), le fournisseur doit aussi
/// rester activé et configuré dans le runtime, jamais personnel. Vide = tout refusé au mandataire.
#[must_use]
pub fn current_child_models(
    policy: &LlmPolicy,
    configured: bool,
    provider: &str,
    wanted: &[String],
    granted: bool,
) -> Vec<String> {
    let listed = crate::state::models_for(policy, provider);
    wanted
        .iter()
        .filter(|m| listed.contains(m) && (!granted || model_listed(Some(policy), configured, provider, m)))
        .cloned()
        .collect()
}

/// Ensemble de modèles d'un enfant, partagé avec son mandataire et **lié à la politique courante** : un modèle retiré
/// par l'admin, un fournisseur désactivé ou un accord réutilisable qui n'est plus servi par l'API cessent d'être
/// servis aussitôt ([`sync_models`]).
#[derive(Debug, Clone)]
struct ChildModels {
    set: ModelSet,
    provider: String,
    /// Modèles choisis au lancement (palier et paliers supérieurs, ou le modèle autorisé).
    wanted: Vec<String>,
    /// `None` : choix du routeur ; `Some(true)` : accord réutilisable, relu dans l'API ; `Some(false)` : `once`.
    grant: Option<bool>,
    /// Accord retiré (relu absent dans l'API) : définitif, la politique ne le rétablit pas.
    revoked: Arc<std::sync::atomic::AtomicBool>,
}

impl ChildModels {
    fn revoked(&self) -> bool {
        self.revoked.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn revoke(&self) {
        self.revoked.store(true, std::sync::atomic::Ordering::SeqCst);
        self.set.set(Vec::new());
    }

    fn sync(&self, policy: &LlmPolicy, configured: bool) {
        let models = if self.revoked() {
            Vec::new()
        } else {
            current_child_models(policy, configured, &self.provider, &self.wanted, self.grant.is_some())
        };
        self.set.set(models);
    }
}

/// L'accord réutilisable d'un enfant est-il encore servi par l'API (révocation par l'utilisateur, effacement par
/// l'admin, PC151) ? Lecture stricte : une réponse illisible ou une erreur valent refus.
async fn grant_served(rt: &Runtime, session: &str, info: (&str, &str), m: &ChildModels) -> bool {
    let (user, auth_id) = info;
    let Some(model) = m.wanted.first() else { return false };
    match rt.api.signed(Method::Get, &conv_path(session, "/model-grants"), None, Some(auth_id)).await {
        Ok(r) if (200..300).contains(&r.status) => serde_json::from_slice::<ModelGrantsResponse>(&r.body)
            .is_ok_and(|g| usable_grants(&g, session, user, &m.provider, model).iter().any(|(_, once)| !once)),
        _ => false,
    }
}

/// Aligne les modèles des enfants lancés ou en file sur la politique courante (`llm-policy`) et relit dans l'API
/// leurs accords réutilisables (15 §6.6, §6.7, PC151). Appelé à chaque relecture de la politique.
pub async fn sync_models(rt: &Arc<Runtime>) {
    let mut recheck: Vec<(String, String, String, ChildModels)> = Vec::new();
    {
        let st = rt.state.lock().await;
        let Some(policy) = st.policy.as_ref() else { return };
        let reg = lock(rt);
        let running = reg.parents.iter().flat_map(|(s, p)| p.running.values().map(move |c| (s, &p.info, &c.models)));
        let queued = reg
            .queue
            .iter()
            .filter_map(|q| reg.parents.get(&q.key.session).map(|p| (&q.key.session, &p.info, &q.prepared.models)));
        for (session, info, m) in running.chain(queued) {
            m.sync(policy, rt.config.llm.providers.contains_key(&m.provider));
            if m.grant == Some(true) && !m.revoked() {
                recheck.push((session.clone(), info.user_id.clone(), info.auth_id.clone(), m.clone()));
            }
        }
    }
    for (session, user, auth_id, m) in recheck {
        if !grant_served(rt, &session, (&user, &auth_id), &m).await {
            tracing::info!(code = "child_grant_revoked", "accord de modèle d'un enfant retiré");
            m.revoke();
        }
    }
}

// ---------------------------------------------------------------------------
// Registre
// ---------------------------------------------------------------------------

/// Ce que le superviseur sait d'un parent (fixé au lancement de son worker, sauf `subagents_allowed`).
#[derive(Debug)]
pub struct ParentInfo {
    /// Époque du bail du parent.
    pub epoch: u64,
    /// Propriétaire.
    pub user_id: String,
    /// Autorisation de la conversation.
    pub auth_id: String,
    /// Vers le worker parent (`child_event`).
    pub tx: mpsc::Sender<ToWorker>,
    /// `init` du parent (sans clé).
    pub init: Init,
    /// Route LLM du parent (fournisseur, URL, budget, compteur de la conversation).
    pub route: Option<LlmRoute>,
    /// Bail : `subagents` autorisé et activé (12 §11.1). Passe à faux, **définitivement** pour ce worker, dès qu'un
    /// renouvellement du bail ne le rend plus ([`revoke_subagents`]) ; relu à chaque usage (PC146).
    pub subagents_allowed: std::sync::atomic::AtomicBool,
    /// Bail : `webAllowed`.
    pub web_allowed: bool,
    /// Instant de lecture des droits (avant le bail), pour les routes `web` / `cdn` des enfants.
    pub granted_at: Instant,
    /// Socket `cdn` du parent.
    pub cdn: bool,
    /// `maxSubagentsPerTurn` de l'org, borné par [`MAX_PER_TURN`].
    pub max_per_turn: u64,
    /// `maxStrongTokensPerTurn` de l'org (15 §6.8) ; `u64::MAX` = aucun plafond (API ancienne).
    pub max_strong_tokens: u64,
    /// Tokens des enfants du palier `strong` dans le tour en cours, d'après le compteur du mandataire (`usage`).
    /// Remis à zéro à la fin réelle du tour ([`Registry::on_status`]).
    pub strong_used: std::sync::atomic::AtomicU64,
}

impl ParentInfo {
    /// Tokens restants sous le plafond `strong` du tour (0 : atteint, le routeur redescend à `main`).
    #[must_use]
    pub fn strong_tokens_left(&self) -> u64 {
        self.max_strong_tokens.saturating_sub(self.strong_used.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Impute au tour les tokens d'un enfant : seuls ceux du palier `strong` comptent.
    pub fn note_child_usage(&self, tier: Option<Tier>, prompt: u64, completion: u64) {
        if tier == Some(Tier::Strong) {
            let n = prompt.saturating_add(completion);
            let _ = self.strong_used.fetch_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |v| Some(v.saturating_add(n)),
            );
        }
    }

    /// Politique `subagents` du dernier bail connu (PC146 : relue à chaque usage).
    #[must_use]
    pub fn subagents_allowed(&self) -> bool {
        self.subagents_allowed.load(std::sync::atomic::Ordering::SeqCst)
    }
}

struct RunningChild {
    kill: watch::Sender<Option<&'static str>>,
    models: ChildModels,
}

struct ParentEntry {
    info: Arc<ParentInfo>,
    /// Enfants demandés dans le tour en cours.
    turn_count: u64,
    /// Identifiants déjà employés par ce worker.
    used: HashSet<String>,
    /// Enfants lancés (ou en lancement).
    running: HashMap<String, RunningChild>,
    /// Enfants en préparation (accord, manifeste) ; `true` : `child_cancel` reçu pendant la préparation.
    preparing: HashMap<String, bool>,
}

struct Queued {
    key: QueueKey,
    child_id: String,
    /// Époque du bail du parent qui a demandé l'enfant (recomparée au lancement).
    epoch: u64,
    prepared: Box<Prepared>,
}

/// Registre des enfants (sous un verrou `std`, jamais tenu pendant un `await` ; toujours pris **après** le verrou
/// d'état quand les deux le sont).
#[derive(Default)]
pub struct Registry {
    parents: HashMap<String, ParentEntry>,
    queue: Vec<Queued>,
    last_user: Option<String>,
}

impl core::fmt::Debug for Registry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Registry")
            .field("parents", &self.parents.len())
            .field("running", &self.running_total())
            .field("queued", &self.queue.len())
            .finish()
    }
}

impl Registry {
    /// Enfants lancés (ou en lancement) dans tout le runtime.
    #[must_use]
    pub fn running_total(&self) -> usize {
        self.parents.values().map(|p| p.running.len()).sum()
    }

    /// Enfants en file.
    #[must_use]
    pub fn queued_total(&self) -> usize {
        self.queue.len()
    }

    /// Enfants lancés d'une conversation.
    #[must_use]
    pub fn running_of(&self, session: &str) -> usize {
        self.parents.get(session).map_or(0, |p| p.running.len())
    }

    fn live(&self, session: &str, epoch: u64) -> Option<&ParentEntry> {
        self.parents.get(session).filter(|p| p.info.epoch == epoch)
    }

    fn live_mut(&mut self, session: &str, epoch: u64) -> Option<&mut ParentEntry> {
        self.parents.get_mut(session).filter(|p| p.info.epoch == epoch)
    }

    /// Prochain enfant de la file à lancer (tourniquet, places libres), inscrit parmi les enfants lancés de son
    /// parent. Une entrée d'une **autre époque** du parent (bail perdu puis repris) est jetée, jamais lancée sous le
    /// nouveau parent. `None` : rien à lancer.
    #[allow(clippy::type_complexity)]
    fn take_next(
        &mut self,
        parents_active: usize,
        max_workers: usize,
    ) -> Option<(Queued, Arc<ParentInfo>, watch::Receiver<Option<&'static str>>)> {
        loop {
            let keys: Vec<QueueKey> = self.queue.iter().map(|q| q.key.clone()).collect();
            let i = pick_next(&keys, &|s| self.running_of(s), self.last_user.as_deref())?;
            let parent_running = keys.get(i).map_or(usize::MAX, |k| self.running_of(&k.session));
            if !can_start(parent_running, self.running_total(), parents_active, max_workers) {
                return None;
            }
            let q = self.queue.remove(i);
            self.last_user = Some(q.key.user.clone());
            let Some(p) = self.live_mut(&q.key.session, q.epoch) else {
                tracing::warn!(code = "child_stale_epoch", "enfant en file d'une autre époque du parent : jeté");
                continue;
            };
            // Politique `subagents` retirée depuis la demande (renouvellement du bail) : jamais lancé.
            if !p.info.subagents_allowed() {
                fail_later(&p.info.tx, &q.child_id, "subagent_limit", json!({ "state": "failed" }));
                continue;
            }
            let (kill_tx, kill_rx) = watch::channel(None);
            p.running.insert(q.child_id.clone(), RunningChild { kill: kill_tx, models: q.prepared.models.clone() });
            let info = Arc::clone(&p.info);
            return Some((q, info, kill_rx));
        }
    }
}

/// Verrou du registre (empoisonné : on continue avec l'état). Jamais tenu pendant un `await`.
pub fn lock(rt: &Runtime) -> std::sync::MutexGuard<'_, Registry> {
    rt.children.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Enregistre le parent qui vient d'être lancé.
pub fn register_parent(rt: &Runtime, session: &str, info: ParentInfo) {
    let entry = ParentEntry {
        info: Arc::new(info),
        turn_count: 0,
        used: HashSet::new(),
        running: HashMap::new(),
        preparing: HashMap::new(),
    };
    lock(rt).parents.insert(session.to_owned(), entry);
}

/// Renouvellement du bail du parent sans `features.subagentsAllowed = true` (PC146) : plus aucun `child_spawn` de ce
/// worker n'est accepté ni lancé, même si le manifeste qu'il a reçu offre encore `spawn_subagent`. Définitif : un
/// renouvellement ultérieur qui le rendrait de nouveau ne rouvre rien (seul un nouveau worker relit le bail).
pub fn revoke_subagents(rt: &Runtime, session: &str, epoch: u64) {
    if let Some(p) = lock(rt).live(session, epoch) {
        p.info.subagents_allowed.store(false, std::sync::atomic::Ordering::SeqCst);
        tracing::info!(code = "subagents_withdrawn", "politique `subagents` retirée au renouvellement du bail");
    }
}

/// Fin du parent (08 §5.1 règle 4) : ses enfants sont tués (`cgroup.kill`), sa file vidée ; aucun ne survit.
pub async fn parent_gone(rt: &Arc<Runtime>, session: &str, epoch: u64) {
    {
        let mut reg = lock(rt);
        if reg.live(session, epoch).is_none() {
            return;
        }
        if let Some(p) = reg.parents.remove(session) {
            for c in p.running.values() {
                let _ = c.kill.send(Some("cancelled"));
            }
        }
        reg.queue.retain(|q| q.key.session != session);
    }
    dispatch(rt).await;
}

/// Le tour du parent est-il **réellement** fini (15 §2.5) ? Seulement `idle` (fin normale), `failed` ou `cancelled`.
/// Une attente en cours de tour (`awaiting_user` d'`ask_question` ou de `request_model_access`,
/// `awaiting_confirmation`, `awaiting_key`…) ou tout autre statut ne l'est pas : le compte des 8 enfants continue.
#[must_use]
pub fn turn_ended(status: &str) -> bool {
    matches!(status, "idle" | "failed" | "cancelled")
}

impl Registry {
    fn on_status(&mut self, session: &str, status: &str) {
        let queued = self.queue.iter().any(|q| q.key.session == session);
        if let Some(p) = self.parents.get_mut(session)
            && turn_ended(status)
            && p.running.is_empty()
            && p.preparing.is_empty()
            && !queued
        {
            p.turn_count = 0;
            p.info.strong_used.store(0, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Statut du parent : seule la fin réelle du tour ([`turn_ended`], aucun enfant actif) remet à zéro le compte des
/// enfants du tour.
pub fn on_parent_status(rt: &Runtime, session: &str, status: &str) {
    lock(rt).on_status(session, status);
}

fn event(child_id: &str, kind: &str, fields: Value) -> ToWorker {
    let fields = match fields {
        Value::Object(o) => o.into_iter().collect(),
        _ => BTreeMap::new(),
    };
    ToWorker::Json(SupervisorMsg::ChildEvent(ChildEventMsg {
        child_id: child_id.to_owned(),
        kind: kind.to_owned(),
        fields,
    }))
}

/// Évènement non terminal (`queued`, `started`, `delta`, `tool`, `usage`) : perdu si le canal du parent est plein.
fn send_event(tx: &mpsc::Sender<ToWorker>, child_id: &str, kind: &str, fields: Value) {
    let _ = tx.try_send(event(child_id, kind, fields));
}

/// Évènement **terminal** (`done`, `failed`) : jamais perdu derrière un flot de `delta` ; il attend une place dans
/// le canal du parent (au plus [`TERMINAL_SEND`], puis le parent est tenu pour absent). `false` s'il n'a pas pu
/// être remis (parent parti ou bloqué).
async fn send_terminal(tx: &mpsc::Sender<ToWorker>, child_id: &str, kind: &str, fields: Value) -> bool {
    matches!(tokio::time::timeout(TERMINAL_SEND, tx.send(event(child_id, kind, fields))).await, Ok(Ok(())))
}

async fn fail(tx: &mpsc::Sender<ToWorker>, child_id: &str, code: &str, header: Value) {
    if !send_terminal(tx, child_id, "failed", json!({ "code": code, "header": header })).await {
        tracing::warn!(code = "child_event_lost", "évènement terminal d'un enfant non remis au parent");
    }
}

/// [`fail`] depuis un contexte synchrone (verrou du registre tenu) : remis par une tâche, jamais perdu.
fn fail_later(tx: &mpsc::Sender<ToWorker>, child_id: &str, code: &'static str, header: Value) {
    let (tx, child_id) = (tx.clone(), child_id.to_owned());
    tokio::spawn(async move { fail(&tx, &child_id, code, header).await });
}

/// `child_cancel` du parent : l'enfant lancé est tué, celui en file retiré, celui en préparation marqué (il ne sera
/// ni mis en file ni lancé, et aucun accord `once` ne sera consommé) ; tous finissent `cancelled`.
pub fn cancel(rt: &Arc<Runtime>, session: &str, epoch: u64, child_id: &str) {
    let mut reg = lock(rt);
    let Some(p) = reg.live_mut(session, epoch) else { return };
    let tx = p.info.tx.clone();
    if let Some(c) = p.running.get(child_id) {
        let _ = c.kill.send(Some("cancelled"));
        return;
    }
    if let Some(cancelled) = p.preparing.get_mut(child_id) {
        *cancelled = true;
        return;
    }
    let before = reg.queue.len();
    reg.queue.retain(|q| !(q.key.session == session && q.child_id == child_id));
    if reg.queue.len() != before {
        fail_later(&tx, child_id, "cancelled", json!({ "state": "cancelled" }));
    }
}

// ---------------------------------------------------------------------------
// Lancement
// ---------------------------------------------------------------------------

/// Enfant prêt à être lancé : tout est décidé (clés, outils, route, `init`).
struct Prepared {
    init: Init,
    keys: Vec<KeyEntry>,
    spec: WorkerSpec,
    ctx: RouteCtx,
    meters: Vec<TokenMeter>,
    model: String,
    tier: Option<Tier>,
    /// Accords `once` à consommer juste avant la mise en file ([`consume_grant`]).
    consume: Vec<String>,
    models: ChildModels,
}

/// `child_spawn` d'un parent (06 §4, 15 §2.2). Les refus de forme et de plafond sont immédiats ; la préparation
/// (accord de modèle, manifeste) se fait dans une tâche, puis l'enfant est lancé ou mis en file.
pub fn on_spawn(rt: &Arc<Runtime>, session: &str, epoch: u64, msg: ChildSpawnMsg) {
    let (info, refs) = {
        let mut reg = lock(rt);
        let Some(p) = reg.live_mut(session, epoch) else { return };
        let tx = p.info.tx.clone();
        let refs = match validate_spawn(&msg) {
            Ok(r) => r,
            Err(code) => {
                fail_later(&tx, &msg.child_id, "failed", json!({ "state": "failed", "error": code }));
                return;
            }
        };
        if p.used.contains(&msg.child_id) {
            fail_later(&tx, &msg.child_id, "failed", json!({ "state": "failed", "error": "invalid_child_spawn" }));
            return;
        }
        // Politique `subagents` (bail) et `maxSubagentsPerTurn` (0 = désactivé), bornés par le runtime (G4).
        let cap = p.info.max_per_turn.min(MAX_PER_TURN);
        if !p.info.subagents_allowed() || p.turn_count >= cap {
            fail_later(&tx, &msg.child_id, "subagent_limit", json!({ "state": "failed" }));
            return;
        }
        p.turn_count = p.turn_count.saturating_add(1);
        p.used.insert(msg.child_id.clone());
        p.preparing.insert(msg.child_id.clone(), false);
        (Arc::clone(&p.info), refs)
    };
    let rt = Arc::clone(rt);
    let session = session.to_owned();
    tokio::spawn(async move {
        let child_id = msg.child_id.clone();
        let mut prepared = prepare(&rt, &session, &info, &msg, refs).await;
        // `child_cancel` reçu pendant la préparation : vérifié avant de consommer quoi que ce soit.
        let cancelled_now =
            || lock(&rt).live(&session, epoch).map(|p| p.preparing.get(&child_id).copied().unwrap_or(false));
        // L'accord `once` n'est consommé qu'ici, une fois tous les contrôles passés, juste avant la mise en file.
        if let Ok(p) = &prepared
            && !p.consume.is_empty()
        {
            match cancelled_now() {
                None => return,
                Some(true) => prepared = Err("cancelled"),
                Some(false) => {
                    if let Err(code) = consume_grant(&rt, &session, &info.auth_id, &p.consume).await {
                        prepared = Err(code);
                    }
                }
            }
        }
        let refused = {
            let mut reg = lock(&rt);
            let Some(p) = reg.live_mut(&session, epoch) else { return };
            let cancelled = p.preparing.remove(&child_id).unwrap_or(false);
            match prepared {
                _ if cancelled => Some("cancelled"),
                Ok(prepared) => {
                    reg.queue.push(Queued {
                        key: QueueKey { user: info.user_id.clone(), session: session.clone() },
                        child_id: child_id.clone(),
                        epoch,
                        prepared: Box::new(prepared),
                    });
                    None
                }
                Err(code) => Some(code),
            }
        };
        if let Some(code) = refused {
            let state = if code == "cancelled" { "cancelled" } else { "failed" };
            fail(&info.tx, &child_id, code, json!({ "state": state, "profile": msg.profile.as_str() })).await;
            return;
        }
        dispatch(&rt).await;
        let mine = |q: &Queued| q.key.session == session && q.child_id == child_id && q.epoch == epoch;
        // Encore en file (vérifié sous le verrou, avant qu'un `dispatch` ne l'en retire) : `queued` précède `started`.
        {
            let reg = lock(&rt);
            if !reg.queue.iter().any(mine) {
                return;
            }
            send_event(&info.tx, &child_id, "queued", json!({}));
        }
        // Attente en file bornée (durée d'un tour du parent, au plus 600 s) : sans place (runtime plein, ou
        // `max_workers` = 1 et aucune place d'enfant), l'enfant échoue proprement au lieu d'attendre sans fin.
        tokio::time::sleep(queue_wait(&info)).await;
        let expired = {
            let mut reg = lock(&rt);
            let before = reg.queue.len();
            reg.queue.retain(|q| !mine(q));
            reg.queue.len() != before
        };
        if expired {
            fail(&info.tx, &child_id, "failed", json!({ "state": "failed", "error": "child_queue_timeout" })).await;
        }
    });
}

/// Attente au plus d'un enfant en file : la durée d'un tour du parent, bornée à [1 s, 600 s].
fn queue_wait(info: &ParentInfo) -> Duration {
    Duration::from_secs(info.init.limits.max_turn_duration_secs.clamp(1, CHILD_MAX_SECS))
}

/// Lance les enfants en file tant que des places sont libres (tourniquet par utilisateur).
pub fn dispatch(rt: &Arc<Runtime>) -> crate::launcher::BoxFuture<'static, ()> {
    // Futur boxé `Send` : `run_child` rappelle `dispatch` (récursion entre tâches).
    let rt = Arc::clone(rt);
    Box::pin(async move {
        let rt = &rt;
        loop {
            // Ordre des verrous : état, puis registre (tenus ensemble : le lancement d'un parent compte les enfants sous
            // le même ordre, aucune place n'est donnée deux fois).
            let st = rt.state.lock().await;
            let parents_active = st.active_workers();
            let next = lock(rt).take_next(parents_active, rt.config.limits.max_workers);
            drop(st);
            let Some((q, info, kill_rx)) = next else { return };
            let rt2 = Arc::clone(rt);
            tokio::spawn(async move {
                run_child(rt2, q.key.session, info, q.child_id, *q.prepared, kill_rx).await;
            });
        }
    })
}

/// Encode un composant de chemin déjà vérifié comme identifiant.
fn conv_path(session: &str, rest: &str) -> String {
    format!("{}/conversations/{session}{rest}", runtime_protocol::api::CHANNEL_PREFIX)
}

/// Autorisation d'un autre fournisseur ou modèle, lue dans l'API (15 §6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Grant {
    provider: String,
    model: String,
    /// Accords `once` candidats, à consommer **en dernier**, juste avant la mise en file ; vide si un accord
    /// réutilisable (`conversation`, `always`) couvre l'enfant.
    once: Vec<String>,
}

/// Résout l'autre fournisseur ou modèle demandé (15 §6.6) : `Ok(None)` = rien à autoriser (choix du routeur),
/// `Ok(Some(..))` = autorisation lue (un `once` n'est **pas** encore consommé : [`consume_grant`]), `Err(code)`
/// sinon.
async fn resolve_model(
    rt: &Arc<Runtime>,
    session: &str,
    info: &ParentInfo,
    wanted: &pipe::ChildModel,
    router_choice: Option<(&str, &str)>,
) -> Result<Option<Grant>, &'static str> {
    let listed = {
        let st = rt.state.lock().await;
        let configured = rt.config.llm.providers.contains_key(&wanted.provider);
        model_listed(st.policy.as_ref(), configured, &wanted.provider, &wanted.model_id)
    };
    if !listed {
        return Err("model_not_allowed");
    }
    if router_choice == Some((wanted.provider.as_str(), wanted.model_id.as_str())) {
        return Ok(None);
    }
    // Lecture dans l'API (jamais d'après une réponse de carte, ni d'après le worker) ; filtre de l'API recontrôlé.
    let auth = Some(info.auth_id.as_str());
    let r = rt.api.signed(Method::Get, &conv_path(session, "/model-grants"), None, auth).await;
    let grants = match r {
        Ok(r) if (200..300).contains(&r.status) => {
            serde_json::from_slice::<ModelGrantsResponse>(&r.body).map_err(|_| "model_grant_required")?
        }
        _ => return Err("model_grant_required"),
    };
    let usable = usable_grants(&grants, session, &info.user_id, &wanted.provider, &wanted.model_id);
    if usable.is_empty() {
        return Err("model_grant_required");
    }
    // Un accord réutilisable passe avant tout `once` (tri de `usable_grants`) : rien à consommer.
    let once =
        if usable.iter().any(|(_, once)| !once) { Vec::new() } else { usable.into_iter().map(|(id, _)| id).collect() };
    Ok(Some(Grant { provider: wanted.provider.clone(), model: wanted.model_id.clone(), once }))
}

/// Consomme un accord `once` (15 §6.6) : appelé **en dernier**, quand tous les contrôles qui peuvent échouer
/// (manifeste, règle des deux, URL du fournisseur, annulation) sont passés, juste avant la mise en file. Consommé
/// par l'API dans un `updateMany` conditionné ; 409 = déjà servi ailleurs, on essaie le suivant.
async fn consume_grant(rt: &Arc<Runtime>, session: &str, auth_id: &str, once: &[String]) -> Result<(), &'static str> {
    if once.is_empty() {
        return Ok(());
    }
    for id in once {
        let path = conv_path(session, &format!("/model-grants/{id}/consume"));
        if let Ok(r) = rt.api.signed(Method::Post, &path, None, Some(auth_id)).await
            && (200..300).contains(&r.status)
        {
            return Ok(());
        }
    }
    Err("model_grant_required")
}

/// Palier et modèle d'un enfant (15 §6.4) : le routeur du worker, avec le plafond `strong` **du tour** tenu par le
/// superviseur d'après les `usage` des enfants ([`ParentInfo::strong_tokens_left`]) ; atteint, `strong` devient `main`.
fn route_child(
    info: &ParentInfo,
    models: &TierModels,
    profile: ChildProfile,
    difficulty: Difficulty,
    context_tokens: u64,
    main_effort: pipe::ReasoningEffort,
) -> model_router::Route {
    model_router::route(
        &RouteInput {
            usage: Usage::Child,
            profile: Some(match profile {
                ChildProfile::Synco => Profile::Synco,
                ChildProfile::Web => Profile::Web,
                ChildProfile::Analyst => Profile::Analyst,
            }),
            difficulty,
            context_tokens,
            strong_tokens_left: info.strong_tokens_left(),
            models,
            main_effort,
        },
        &|_| None,
    )
}

/// Décide tout ce qu'un enfant reçoit (15 §2.4, §6.4, §6.6, §6.7 ; 06 §3.4 ; 10 §5).
async fn prepare(
    rt: &Arc<Runtime>,
    session: &str,
    info: &ParentInfo,
    msg: &ChildSpawnMsg,
    refs: Refs,
) -> Result<Prepared, &'static str> {
    let parent_route = info.route.clone().ok_or("failed")?;
    let profile = msg.profile;
    // 1. Modèle : routeur du superviseur sur les paliers du fournisseur de la conversation.
    let (tier_models, main_effort) = {
        let st = rt.state.lock().await;
        let entry =
            st.policy.as_ref().and_then(|p| p.providers.iter().find(|e| e.id == parent_route.provider)).cloned();
        (
            entry.and_then(|e| e.tier_models()).map(|(light, main, strong)| TierModels { light, main, strong }),
            info.init.llm.reasoning_effort,
        )
    };
    let context =
        u64::try_from(msg.task.len().saturating_add(msg.input.as_ref().map_or(0, String::len)) / 4).unwrap_or(u64::MAX);
    let routed = tier_models.as_ref().map(|models| {
        let r = route_child(info, models, profile, Difficulty::parse(msg.difficulty.as_deref()), context, main_effort);
        (r, models.clone())
    });
    // 2. Autre fournisseur ou modèle : seulement avec une autorisation lue dans l'API.
    let grant = match &msg.model {
        Some(wanted) => {
            let choice = routed.as_ref().map(|(r, _)| (parent_route.provider.as_str(), r.model.as_str()));
            resolve_model(rt, session, info, wanted, choice).await?
        }
        None => None,
    };
    let consume = grant.as_ref().map(|g| g.once.clone()).unwrap_or_default();
    let grant_kind = grant.as_ref().map(|g| g.once.is_empty());
    let (provider, base_url, model, tier, effort, allowed): (String, String, String, Option<Tier>, _, Vec<String>) =
        match grant {
            Some(Grant { provider, model, .. }) => {
                let base = {
                    let st = rt.state.lock().await;
                    rt.provider_base_url(st.policy.as_ref(), &provider)?
                };
                (provider, base.1, model.clone(), None, main_effort, vec![model])
            }
            None => {
                let (r, models) = routed.ok_or("model_not_allowed")?;
                // `{ palier choisi } ∪ { paliers supérieurs }` (repli 15 §6.9), dédoublonné.
                let mut allowed: Vec<String> = Vec::new();
                let strong_capped = info.strong_tokens_left() == 0;
                for t in [Tier::Light, Tier::Main, Tier::Strong].into_iter().filter(|t| *t >= r.tier) {
                    let m = models.model(t).to_owned();
                    // Plafond `strong` atteint : le repli ne remonte pas au palier le plus cher.
                    if t == Tier::Strong && strong_capped && m != r.model {
                        continue;
                    }
                    if !allowed.contains(&m) {
                        allowed.push(m);
                    }
                }
                (parent_route.provider.clone(), parent_route.base_url.clone(), r.model, Some(r.tier), r.effort, allowed)
            }
        };
    let provider_enum = Runtime::provider_enum(&provider).ok_or("model_not_allowed")?;
    // 3. Outils : manifeste servi au parent ∩ profil (règle 1, G1).
    let web_available = profile == ChildProfile::Web && info.web_allowed && rt.launcher.web_tools().is_some();
    let tools = if profile == ChildProfile::Analyst {
        BTreeMap::new()
    } else {
        let r = rt.api.signed(Method::Get, &conv_path(session, "/tools"), None, Some(&info.auth_id)).await;
        let specs = match r {
            Ok(r) if (200..300).contains(&r.status) => {
                parse_manifest(&serde_json::from_slice::<Value>(&r.body).unwrap_or(Value::Null))
            }
            _ => return Err("failed"),
        };
        child_tools(&specs, &info.init.tool_policy, profile, web_available)
    };
    let web = web_available && tools.keys().any(|t| WEB_TOOLS.contains(&t.as_str()));
    let cdn = profile == ChildProfile::Synco && info.cdn;
    // 4. Clés : délégation du propriétaire ∩ `refs` (règle 2) ; règle des deux (G2).
    let keys = {
        let st = rt.state.lock().await;
        let held = st.vault.get(&info.user_id).map(crate::vault::OpenDelegation::key_ids).unwrap_or_default();
        let ids = child_key_ids(&held, profile, &refs);
        st.vault.org_keys(&info.user_id, &ids, now_secs())
    };
    two_rule(&keys, web)?;
    // 5. Budget (G5) : compteur de la conversation (partagé) et quota propre de l'enfant.
    let child_meter = TokenMeter::new("proxy_child_token_budget", CHILD_MAX_TOKENS, CHILD_MAX_TOKENS, CHILD_MAX_SECS);
    let meters: Vec<TokenMeter> = parent_route.meters.iter().cloned().chain([child_meter]).collect();
    let mut limits = info.init.limits;
    limits.max_steps_per_turn = limits.max_steps_per_turn.min(CHILD_MAX_STEPS);
    limits.max_turn_duration_secs = limits.max_turn_duration_secs.min(CHILD_MAX_SECS);
    let budget = LlmBudget {
        max_tokens_per_conversation: limits.max_tokens_per_conversation.min(CHILD_MAX_TOKENS),
        ..LlmBudget::from_limits(&limits)
    };
    // Ensemble partagé avec le mandataire, lié à la politique courante (15 §6.7) : jamais figé au lancement.
    let model_set = ModelSet::from(allowed.clone());
    let models = ChildModels {
        set: model_set.clone(),
        provider: provider.clone(),
        wanted: allowed.clone(),
        grant: grant_kind,
        revoked: Arc::default(),
    };
    let route = LlmRoute {
        provider: provider.clone(),
        base_url: base_url.clone(),
        budget,
        allowed_models: model_set.clone(),
        meters: meters.clone(),
    };
    let tool_policy: BTreeMap<String, ToolPolicy> = tools.iter().map(|(n, t)| (n.clone(), t.policy)).collect();
    let pricing = if provider == parent_route.provider { info.init.llm.pricing } else { None };
    let init = Init {
        llm: LlmConfig {
            provider: provider_enum,
            model: model.clone(),
            base_url,
            reasoning_effort: effort,
            pricing,
            context_tokens: None,
        },
        limits,
        tool_policy,
        web: Some(pipe::WebInit {
            available: web,
            provider: if web { rt.launcher.web_tools().map(|w| w.provider.to_owned()) } else { None },
            fetch: web && rt.launcher.web_tools().is_some_and(|w| w.fetch),
        }),
        cdn_relay: cdn,
        // Jamais de signature `rt1` pour un enfant (15 §2.4 règle 6).
        delegation_id: None,
        role: Some(WorkerRole::Child),
        child: Some(ChildInit {
            child_id: msg.child_id.clone(),
            parent_tool_call_id: msg.parent_tool_call_id.clone(),
            profile,
            task: msg.task.clone(),
            input: msg.input.clone(),
            refs: refs.all.clone(),
            max_steps: CHILD_MAX_STEPS,
            max_actions: CHILD_MAX_ACTIONS,
            max_result_bytes: u64::try_from(MAX_RESULT_BYTES).unwrap_or(u64::MAX),
            tier: tier.map(|t| t.as_str().to_owned()),
            allowed_models: allowed,
        }),
        ..info.init.clone()
    };
    let spec = WorkerSpec {
        session_id: session.to_owned(),
        user_id: info.user_id.clone(),
        resources: ResourceLimits {
            memory_max_bytes: CHILD_MEMORY_BYTES,
            cpu_max_percent: CHILD_CPU_PERCENT,
            pids_max: CHILD_PIDS,
        },
        llm: Some(route),
        web: web.then(|| crate::sandbox::web_proxy::WebRoute {
            user_id: info.user_id.clone(),
            window_secs: CHILD_MAX_SECS,
            granted_at: info.granted_at,
        }),
        cdn: cdn.then(|| crate::sandbox::cdn_proxy::CdnRoute {
            user_id: info.user_id.clone(),
            window_secs: CHILD_MAX_SECS,
            granted_at: info.granted_at,
        }),
        child: true,
    };
    let ctx = RouteCtx { session_id: session.to_owned(), profile, refs, tools, cdn, provider };
    Ok(Prepared { init, keys, spec, ctx, meters, model, tier, consume, models })
}

// ---------------------------------------------------------------------------
// Conduite d'un enfant
// ---------------------------------------------------------------------------

/// Ce que l'enfant a fait, pour l'en-tête neutre du superviseur (15 §2.6).
#[derive(Debug, Default)]
struct Activity {
    tools: BTreeMap<String, u64>,
    auto_actions: Vec<(String, String, &'static str)>,
    refs_read: Vec<String>,
    actions: u64,
}

struct ChildRun {
    rt: Arc<Runtime>,
    info: Arc<ParentInfo>,
    child_id: String,
    ctx: RouteCtx,
    to_child: mpsc::Sender<ToWorker>,
    activity: Arc<std::sync::Mutex<Activity>>,
    requests: std::sync::Mutex<TokenBucket>,
    in_flight: Arc<tokio::sync::Semaphore>,
}

fn record<R>(a: &std::sync::Mutex<Activity>, f: impl FnOnce(&mut Activity) -> R) -> R {
    f(&mut a.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
}

/// Fin d'un enfant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Done,
    Failed,
    Cancelled,
    Budget,
    Timeout,
    Forbidden(&'static str),
}

async fn run_child(
    rt: Arc<Runtime>,
    session: String,
    info: Arc<ParentInfo>,
    child_id: String,
    prepared: Prepared,
    mut kill_rx: watch::Receiver<Option<&'static str>>,
) {
    let Prepared { init, keys, spec, ctx, meters, model, tier, models, .. } = prepared;
    let tier_name = tier.map_or("granted", Tier::as_str);
    let header_base =
        json!({ "profile": ctx.profile.as_str(), "provider": ctx.provider, "model": model, "tier": tier_name });
    let spawned = match rt.launcher.spawn(spec).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(code = e.0, "lancement d'un worker enfant impossible");
            fail(&info.tx, &child_id, "failed", json!({ "state": "failed" })).await;
            child_finished(&rt, &session, info.epoch, &child_id).await;
            return;
        }
    };
    let crate::launcher::SpawnedWorker { io, mut process } = spawned;
    // Dashboard (15 §2.7) : le worker de l'enfant est une sous-session ; identifiants, profil, palier, ressources et
    // tokens seulement, jamais le titre ni le contenu.
    let history_run = rt.history.begin_child_run(
        &session,
        &info.user_id,
        (&ctx.provider, &model),
        &crate::dashboard::history::ChildTag::new(&child_id, ctx.profile.as_str(), tier_name),
        now_secs(),
    );
    let mono = Instant::now();
    let mut sampler = tokio::time::interval(Duration::from_secs(5));
    let mut billed = (0u64, 0u64);
    let (mut rd, wr) = tokio::io::split(io);
    let (tx, rx) = mpsc::channel::<ToWorker>(64);
    let writer = tokio::spawn(crate::workers::writer(wr, rx));
    let started = crate::workers::handshake(&mut rd, &tx, init, keys).await;
    let run = Arc::new(ChildRun {
        rt: Arc::clone(&rt),
        info: Arc::clone(&info),
        child_id: child_id.clone(),
        ctx,
        to_child: tx.clone(),
        activity: Arc::default(),
        requests: std::sync::Mutex::new(TokenBucket::new(CHILD_REQUESTS_PER_SEC, CHILD_REQUESTS_BURST)),
        in_flight: Arc::new(tokio::sync::Semaphore::new(CHILD_IN_FLIGHT)),
    });
    let mut end = End::Failed;
    let mut result: Option<(String, Option<Value>, bool)> = None;
    if started {
        tracing::info!(code = "child_started", profile = run.ctx.profile.as_str(), "worker enfant lancé");
        send_event(&info.tx, &child_id, "started", json!({ "model": model, "tier": tier_name }));
        let deadline = tokio::time::Instant::now().checked_add(Duration::from_secs(CHILD_MAX_SECS));
        let mut final_deadline: Option<tokio::time::Instant> = None;
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        // Accord réutilisable : relu dans l'API toutes les minutes (révoqué → plus aucun modèle servi).
        let regrant = models.grant == Some(true);
        let mut grant_tick = tokio::time::interval_at(
            tokio::time::Instant::now().checked_add(GRANT_RECHECK).unwrap_or_else(tokio::time::Instant::now),
            GRANT_RECHECK,
        );
        let mut usage = UsageTrack::default();
        let usage_event =
            |p: u64, c: u64| json!({ "promptTokens": p, "completionTokens": c, "model": model, "tier": tier_name });
        end = loop {
            let child_meter = meters.last();
            let wait_final = sleep_until_opt(final_deadline);
            tokio::select! {
                msg = pipe::read_frame(&mut rd) => match msg {
                    Ok(Frame::Keys(_)) => break End::Forbidden("child_forbidden"),
                    Ok(Frame::Json(j)) => match pipe::decode_json::<WorkerMsg>(&j) {
                        Ok(WorkerMsg::ChildOutput(o)) => match o.kind {
                            ChildOutputKind::Delta if result.is_none() => {
                                send_event(&info.tx, &child_id, "delta", json!({ "text": bound_text(&o.text, MAX_DELTA_BYTES) }));
                            }
                            ChildOutputKind::Delta => {}
                            ChildOutputKind::Final if result.is_none() => {
                                let proposals = o.proposals.as_ref().map(bound_proposals);
                                let refused = matches!(proposals, Some(None));
                                result = Some((bound_text(&o.text, MAX_RESULT_BYTES), proposals.flatten(), refused));
                                final_deadline = tokio::time::Instant::now().checked_add(AFTER_FINAL);
                            }
                            // Un seul résultat final.
                            ChildOutputKind::Final => break End::Forbidden("child_forbidden"),
                        },
                        Ok(WorkerMsg::SignedRequest(req)) => {
                            if let Err(code) = child_relay(&run, req) {
                                break End::Forbidden(code);
                            }
                        }
                        Ok(WorkerMsg::Log(l)) => {
                            if l.is_contentless() {
                                tracing::debug!(code = %l.code, "worker enfant");
                            }
                        }
                        // Déclaration de l'enfant : sert seulement à répartir entrée et sortie ; les tokens signalés sont
                        // ceux du compteur du mandataire (comme `header.tokens`).
                        Ok(WorkerMsg::Metrics(m)) => {
                            usage.declared = (usage.declared.0.max(m.prompt_tokens), usage.declared.1.max(m.completion_tokens));
                        }
                        Ok(WorkerMsg::Done(_)) => {
                            if result.is_some() { break End::Done } else { break End::Failed }
                        }
                        // Liste fermée (06 §4.4) : `sign_message`, `need_key`, `snapshot`, `inbox_ack`, `status`,
                        // `child_spawn` (profondeur 1), `child_cancel`, `event` (un enfant n'a pas `CK`), `ready`.
                        Ok(_) => break End::Forbidden("child_forbidden"),
                        Err(_) => break End::Forbidden("child_forbidden"),
                    },
                    Err(_) => break if result.is_some() { End::Done } else { End::Failed },
                },
                changed = kill_rx.changed() => {
                    if changed.is_err() || kill_rx.borrow().is_some() {
                        break End::Cancelled;
                    }
                }
                () = sleep_until_opt(deadline) => break End::Timeout,
                () = wait_final => break End::Done,
                _ = grant_tick.tick(), if regrant && !models.revoked() => {
                    let (rt, session, user, auth_id, models) = (
                        Arc::clone(&rt),
                        session.clone(),
                        info.user_id.clone(),
                        info.auth_id.clone(),
                        models.clone(),
                    );
                    tokio::spawn(async move {
                        if !grant_served(&rt, &session, (&user, &auth_id), &models).await {
                            tracing::info!(code = "child_grant_revoked", "accord de modèle d'un enfant retiré");
                            models.revoke();
                        }
                    });
                }
                _ = sampler.tick() => {
                    if let Some(u) = process.usage() {
                        let ms = u64::try_from(mono.elapsed().as_millis()).unwrap_or(u64::MAX);
                        rt.history.on_sample(&history_run, u, now_secs(), ms);
                    }
                }
                _ = tick.tick() => {
                    // G5 : budget de la conversation ou quota de l'enfant épuisé → l'enfant est arrêté.
                    if meters.iter().any(TokenMeter::exhausted) {
                        break End::Budget;
                    }
                    if let Some((p, c)) = child_meter.and_then(|m| usage.next(m)) {
                        billed = (billed.0.saturating_add(p), billed.1.saturating_add(c));
                        info.note_child_usage(tier, p, c);
                        send_event(&info.tx, &child_id, "usage", usage_event(p, c));
                    }
                }
            }
        };
        // Derniers tokens facturés, signalés avant l'évènement terminal.
        if let Some((p, c)) = meters.last().and_then(|m| usage.next(m)) {
            billed = (billed.0.saturating_add(p), billed.1.saturating_add(c));
            info.note_child_usage(tier, p, c);
            send_event(&info.tx, &child_id, "usage", usage_event(p, c));
        }
    } else {
        tracing::warn!(code = "child_handshake_failed", "le worker enfant n'a pas démarré");
    }
    // Arrêt : tout enfant non terminé proprement est tué (`cgroup.kill` pour le bac à sable).
    if let Some(u) = process.usage() {
        let ms = u64::try_from(mono.elapsed().as_millis()).unwrap_or(u64::MAX);
        rt.history.on_sample(&history_run, u, now_secs(), ms);
    }
    process.kill();
    let exit = tokio::time::timeout(Duration::from_secs(5), process.wait())
        .await
        .unwrap_or(crate::launcher::WorkerExit::Unknown);
    writer.abort();
    rt.history.on_child_tokens(&history_run, billed.0, billed.1, now_secs());
    // Un enfant est toujours tué en fin de course : « fin anormale » = refus du protocole ou échec du lancement.
    rt.history.end_run(&history_run, exit, !started || matches!(end, End::Forbidden(_)), now_secs());
    if let End::Forbidden(code) = end {
        tracing::error!(code, "worker enfant tué (hors liste fermée)");
        rt.state.lock().await.alert(now_secs(), code);
    }
    let tokens = meters.last().map_or(0, TokenMeter::total);
    let (state, code) = match (end, &result) {
        (End::Done, Some(_)) => ("done", None),
        (End::Cancelled, _) => ("cancelled", Some("cancelled")),
        (End::Budget, _) => ("budget_exceeded", Some("budget_exceeded")),
        (End::Timeout, _) => ("timeout", Some("timeout")),
        _ => ("failed", Some("failed")),
    };
    let mut header = match header_base {
        Value::Object(o) => o,
        _ => serde_json::Map::new(),
    };
    {
        let a = run.activity.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        header.insert("tools".into(), json!(a.tools));
        header.insert(
            "autoActions".into(),
            Value::Array(
                a.auto_actions.iter().map(|(n, id, s)| json!({ "name": n, "toolCallId": id, "state": s })).collect(),
            ),
        );
        header.insert("refsRead".into(), json!(a.refs_read));
    }
    header.insert("tokens".into(), json!(tokens));
    header.insert("state".into(), json!(state));
    if let End::Forbidden(c) = end {
        header.insert("incident".into(), json!(c));
    }
    match (code, result) {
        (None, Some((text, proposals, refused))) => {
            if refused {
                header.insert("proposalsRefused".into(), json!(true));
            }
            let mut fields = serde_json::Map::new();
            fields.insert("result".into(), json!(text));
            fields.insert("header".into(), Value::Object(header));
            if let Some(p) = proposals {
                fields.insert("proposals".into(), p);
            }
            if !send_terminal(&info.tx, &child_id, "done", Value::Object(fields)).await {
                tracing::warn!(code = "child_event_lost", "résultat d'un enfant non remis au parent");
            }
        }
        (code, _) => fail(&info.tx, &child_id, code.unwrap_or("failed"), Value::Object(header)).await,
    }
    child_finished(&rt, &session, info.epoch, &child_id).await;
}

/// Place libérée : l'enfant sort du registre, la file avance.
async fn child_finished(rt: &Arc<Runtime>, session: &str, epoch: u64, child_id: &str) {
    if let Some(p) = lock(rt).live_mut(session, epoch) {
        p.running.remove(child_id);
    }
    dispatch(rt).await;
}

/// `signed_request` d'un enfant : liste fermée (06 §4.4), débit et requêtes en vol bornés, signée avec
/// l'autorisation **du parent**. `Err(code)` : l'enfant est tué.
fn child_relay(run: &Arc<ChildRun>, req: SignedRequest) -> Result<(), &'static str> {
    if req.id.is_empty() || req.id.len() > 64 {
        return Err("child_route_forbidden");
    }
    let reply = |resp: SignedResponse| {
        let _ = run.to_child.try_send(ToWorker::Json(SupervisorMsg::SignedRequestResponse(resp)));
    };
    // Un enfant n'envoie pas de gros corps : une seule partie.
    if req.part != 0 || !req.last {
        reply(SignedResponse::failure(&req.id, "relay_too_large"));
        return Ok(());
    }
    let body = if req.body.is_empty() { None } else { Some(from_b64(&req.body).map_err(|_| "child_route_forbidden")?) };
    let verdict = route_verdict(req.method, &req.path, body.as_deref(), &run.ctx);
    if verdict == Verdict::Forbidden {
        return Err("child_route_forbidden");
    }
    let refuse = |status: u16, code: &str| SignedResponse {
        status,
        headers: [("content-type".to_owned(), "application/json".to_owned())].into_iter().collect(),
        body: b64(json!({ "error": code }).to_string().as_bytes()),
        ..SignedResponse::failure(&req.id, code)
    };
    let taken = run.requests.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take(Instant::now());
    if !taken {
        reply(SignedResponse { status: 429, ..refuse(429, "relay_rate_limited") });
        return Ok(());
    }
    let permits = Arc::clone(&run.in_flight)
        .try_acquire_owned()
        .ok()
        .zip(Arc::clone(&run.rt.relay_permits).try_acquire_owned().ok());
    let Some(permit) = permits else {
        reply(SignedResponse::failure(&req.id, "relay_busy"));
        return Ok(());
    };
    if let Verdict::Execute { name, mutating } = &verdict {
        // 10 outils `auto` mutants au plus (G4) : au-delà, résultat d'erreur, rien n'est envoyé à l'API.
        let allowed = record(&run.activity, |a| {
            let n = a.tools.entry(name.clone()).or_default();
            *n = n.saturating_add(1);
            if !*mutating {
                return true;
            }
            if a.actions >= CHILD_MAX_ACTIONS {
                return false;
            }
            a.actions = a.actions.saturating_add(1);
            true
        });
        if !allowed {
            reply(SignedResponse { error: None, ..refuse(429, "child_action_limit") });
            return Ok(());
        }
    }
    let call_id = if runtime_protocol::ids::is_identifier(&req.id) { req.id.clone() } else { String::new() };
    if let Verdict::Execute { name, mutating } = &verdict {
        send_event(
            &run.info.tx,
            &run.child_id,
            "tool",
            json!({ "name": name, "toolCallId": call_id, "state": "executing", "auto": mutating }),
        );
    }
    let run = Arc::clone(run);
    tokio::spawn(async move {
        let _permit = permit;
        let auth = Some(run.info.auth_id.as_str());
        let result = run.rt.api.signed(Method::from(req.method), &req.path, body, auth).await;
        let parts = match result {
            Ok(r) => {
                let ok = (200..300).contains(&r.status);
                let mut out = r.body;
                match &verdict {
                    Verdict::Manifest if ok => out = filter_manifest(&out, &run.ctx.tools),
                    Verdict::ReadMessage | Verdict::FileDownload
                        if ok && !response_covered(&verdict, &out, &run.ctx.refs) =>
                    {
                        reply_json(&run, &req.id, 403, "key_not_delegated");
                        return;
                    }
                    Verdict::ReadThread(id) | Verdict::ReadIndex(id) if ok => {
                        let kind = if matches!(verdict, Verdict::ReadThread(_)) { "thread" } else { "space" };
                        let r = format!("{kind}:{id}");
                        record(&run.activity, |a| {
                            if !a.refs_read.contains(&r) {
                                a.refs_read.push(r);
                            }
                        });
                    }
                    Verdict::Execute { name, mutating } => {
                        if ok && name == FIND_TOOLS {
                            out = filter_found_tools(&out, &run.ctx.tools);
                        }
                        let state = if ok { "done" } else { "error" };
                        if *mutating {
                            record(&run.activity, |a| a.auto_actions.push((name.clone(), call_id.clone(), state)));
                        }
                        send_event(
                            &run.info.tx,
                            &run.child_id,
                            "tool",
                            json!({ "name": name, "toolCallId": call_id, "state": state, "auto": mutating }),
                        );
                    }
                    _ => {}
                }
                let headers: BTreeMap<String, String> = r
                    .content_type
                    .map(|c| ("content-type".to_owned(), c))
                    .into_iter()
                    .chain(r.retry_after.map(|v| ("retry-after".to_owned(), v)))
                    .collect();
                SignedResponse::split(&req.id, r.status, &headers, &out)
            }
            Err(e) => {
                let code = match e {
                    ApiError::Refused => "relay_refused",
                    ApiError::Decode => "relay_too_large",
                    _ => "relay_network",
                };
                vec![SignedResponse::failure(&req.id, code)]
            }
        };
        for p in parts {
            if run.to_child.send(ToWorker::Json(SupervisorMsg::SignedRequestResponse(p))).await.is_err() {
                break;
            }
        }
    });
    Ok(())
}

/// Attend `deadline`, ou toujours sans échéance.
async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

fn reply_json(run: &ChildRun, id: &str, status: u16, code: &str) {
    let headers = [("content-type".to_owned(), "application/json".to_owned())].into_iter().collect();
    for p in SignedResponse::split(id, status, &headers, json!({ "error": code }).to_string().as_bytes()) {
        let _ = run.to_child.try_send(ToWorker::Json(SupervisorMsg::SignedRequestResponse(p)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::KeyId;

    const S: &str = "sess1";

    fn spawn(profile: ChildProfile, refs: &[&str]) -> ChildSpawnMsg {
        ChildSpawnMsg {
            child_id: "c1".into(),
            parent_tool_call_id: "call_1".into(),
            profile,
            title: "Salon".into(),
            task: "Résume".into(),
            refs: refs.iter().map(|r| (*r).to_owned()).collect(),
            difficulty: None,
            input: None,
            model: None,
        }
    }

    fn refs(list: &[&str]) -> Refs {
        validate_spawn(&spawn(ChildProfile::Synco, list)).unwrap()
    }

    fn kid(kind: KeyKind, r: &str, v: u64) -> KeyId {
        KeyId { kind, reference: r.into(), version: v }
    }

    /// Invariant §8 (L17-mem-rt) : un enfant ne reçoit jamais `MK`, même d'un profil `synco` avec des `refs`, et même
    /// si une `MK` du propriétaire figure parmi les clés détenues. Échoue si `child_key_ids` laisse passer `Memory`.
    #[test]
    fn un_enfant_ne_recoit_jamais_mk() {
        let held = vec![
            kid(KeyKind::Memory, "u1", 1),
            kid(KeyKind::Memory, "u1", 2),
            kid(KeyKind::Thread, "t1", 1),
            kid(KeyKind::Space, "s1", 1),
        ];
        // `memory:u1` demandé en ressource : refusé à la validation ou sans effet sur les clés remises.
        let r = refs(&["thread:t1", "space:s1"]);
        for p in [ChildProfile::Synco, ChildProfile::Web, ChildProfile::Analyst] {
            let got = child_key_ids(&held, p, &r);
            assert!(!got.iter().any(|k| k.kind == KeyKind::Memory), "{p:?} : MK remise à un enfant");
        }
        // Même avec `memory:u1` parmi les `refs` : aucune `MK`, les `thread` et `space` des `refs` restent remis.
        let r2 = refs(&["thread:t1", "space:s1", "memory:u1"]);
        let got = child_key_ids(&held, ChildProfile::Synco, &r2);
        assert_eq!(got, vec![kid(KeyKind::Thread, "t1", 1), kid(KeyKind::Space, "s1", 1)]);
    }

    #[test]
    fn demande_controlee() {
        assert!(validate_spawn(&spawn(ChildProfile::Synco, &["thread:t1", "space:s1", "file:f1"])).is_ok());
        for bad in [&["dm:x"][..], &["support:x"], &["thread:a|b"], &["thread"], &["Thread:t1"]] {
            assert!(validate_spawn(&spawn(ChildProfile::Synco, bad)).is_err(), "{bad:?}");
        }
        let many: Vec<String> = (0..21).map(|i| format!("thread:t{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(validate_spawn(&spawn(ChildProfile::Synco, &many)).is_err());
        let mut m = spawn(ChildProfile::Synco, &[]);
        m.child_id = "C1".into();
        assert!(validate_spawn(&m).is_err(), "identifiant [a-z0-9]");
        let mut m = spawn(ChildProfile::Synco, &[]);
        m.input = Some("x".into());
        assert!(validate_spawn(&m).is_err(), "input réservé à analyst");
        let mut m = spawn(ChildProfile::Analyst, &[]);
        m.input = Some("x".repeat(MAX_INPUT_BYTES + 1));
        assert!(validate_spawn(&m).is_err());
        let mut m = spawn(ChildProfile::Synco, &[]);
        m.difficulty = Some("strong".into());
        assert!(validate_spawn(&m).is_err());
    }

    /// Invariant §8 : un enfant ne reçoit jamais `CK`, une clé hors `refs` ou hors délégation du parent.
    #[test]
    fn cles_de_l_enfant_limitees_aux_refs_jamais_ck() {
        let held = vec![
            kid(KeyKind::Conv, S, 1),
            kid(KeyKind::Thread, "t1", 1),
            kid(KeyKind::Thread, "t1", 2),
            kid(KeyKind::Thread, "t2", 1),
            kid(KeyKind::Space, "s1", 1),
            kid(KeyKind::LlmCredential, "openai", 1),
        ];
        // `conv:<session>` demandé en ressource : jamais la `CK`.
        let r = refs(&["thread:t1", "space:s1", "thread:t9", &format!("conv:{S}")]);
        let got = child_key_ids(&held, ChildProfile::Synco, &r);
        assert_eq!(
            got,
            vec![kid(KeyKind::Thread, "t1", 1), kid(KeyKind::Thread, "t1", 2), kid(KeyKind::Space, "s1", 1)]
        );
        // `t9` hors délégation : aucune clé (le worker rendra `key_not_delegated`).
        assert!(
            !got.iter().any(|k| k.reference == "t9" || k.kind == KeyKind::Conv || k.kind == KeyKind::LlmCredential)
        );
        assert!(child_key_ids(&held, ChildProfile::Synco, &refs(&[])).is_empty(), "sans refs, aucune clé");
        for p in [ChildProfile::Web, ChildProfile::Analyst] {
            assert!(child_key_ids(&held, p, &r).is_empty(), "{p:?} : aucune clé");
        }
    }

    /// Invariant §8 : jamais à la fois une clé et le proxy web (règle des deux).
    #[test]
    fn regle_des_deux() {
        let key = KeyEntry {
            kind: KeyKind::Thread,
            reference: "t1".into(),
            version: 1,
            key: zeroize::Zeroizing::new(vec![1; 32]),
        };
        assert_eq!(two_rule(std::slice::from_ref(&key), true), Err("child_two_rule"));
        assert!(two_rule(std::slice::from_ref(&key), false).is_ok());
        assert!(two_rule(&[], true).is_ok());
    }

    fn manifest() -> Vec<ToolSpec> {
        let tool = |name: &str, mutating: bool, extra: Value| {
            let mut t = json!({ "name": name, "description": "d", "category": "server", "mutating": mutating,
                "interactive": false, "parameters": {} });
            for (k, v) in extra.as_object().unwrap() {
                t[k] = v.clone();
            }
            t
        };
        parse_manifest(&json!({ "version": 1, "tools": [
            tool("read_thread_messages", false, json!({})),
            tool("list_spaces", false, json!({})),
            tool("create_task", true, json!({})),
            tool("rename_task", true, json!({})),
            tool("delete_task", true, json!({ "risk": "R3" })),
            tool("archive_space", true, json!({})),
            tool("spawn_subagent", true, json!({})),
            tool("ask_question", false, json!({ "interactive": true })),
            tool("request_image_upload", false, json!({ "interactive": true })),
            tool("update_steps", false, json!({})),
            tool("send_file", true, json!({})),
            tool("propose_memory", false, json!({})),
            tool("create_thread", true, json!({ "category": "client" })),
            tool("create_file", true, json!({ "runtime": "device_only" })),
            tool("search_messages", false, json!({ "category": "client" })),
            tool("web_search", false, json!({ "sensitive": true, "sensitiveAutoAllowed": true })),
            tool("web_fetch", false, json!({ "sensitive": true, "sensitiveAutoAllowed": true })),
            tool("list_members", false, json!({})),
            tool("find_tools", false, json!({ "defaultPolicy": "auto" })),
        ] }))
    }

    /// Invariant §8 : `outils(enfant) ⊆ outils(parent) ∩ profil` ; jamais `spawn_subagent`, outil interactif,
    /// `create_thread`, `send_file`, `propose_memory` ; jamais un outil `ask`, `deny` ou sensible.
    #[test]
    fn outils_de_l_enfant() {
        let specs = manifest();
        let policy: BTreeMap<String, ToolPolicy> = [
            ("create_task", ToolPolicy::Ask),
            ("rename_task", ToolPolicy::Auto),
            ("delete_task", ToolPolicy::Auto),
            ("list_members", ToolPolicy::Deny),
            ("send_file", ToolPolicy::Auto),
            ("spawn_subagent", ToolPolicy::Auto),
            ("create_thread", ToolPolicy::Auto),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
        let synco = child_tools(&specs, &policy, ChildProfile::Synco, true);
        let names: Vec<&str> = synco.keys().map(String::as_str).collect();
        assert_eq!(names, ["find_tools", "list_spaces", "read_thread_messages", "rename_task", "search_messages"]);
        assert_eq!(synco["rename_task"], ChildTool { mutating: true, policy: ToolPolicy::Auto });
        let parent: HashSet<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        assert!(synco.keys().all(|n| parent.contains(n.as_str())), "sous-ensemble du manifeste du parent");
        assert!(synco.values().all(|t| t.policy == ToolPolicy::Auto), "seulement des outils `auto`");
        let web = child_tools(&specs, &policy, ChildProfile::Web, true);
        assert_eq!(web.keys().map(String::as_str).collect::<Vec<_>>(), ["web_fetch", "web_search"]);
        // Un outil non mutant en `ask` n'est jamais remis.
        let mut ask = policy.clone();
        ask.insert("list_spaces".into(), ToolPolicy::Ask);
        assert!(!child_tools(&specs, &ask, ChildProfile::Synco, true).contains_key("list_spaces"), "lecture en ask");
        // `web_search` en `ask` : exclu, seul `web_fetch` reste ; les deux en `ask` : aucun outil, pas de socket.
        ask.insert("web_search".into(), ToolPolicy::Ask);
        let web = child_tools(&specs, &ask, ChildProfile::Web, true);
        assert_eq!(web.keys().map(String::as_str).collect::<Vec<_>>(), ["web_fetch"]);
        ask.insert("web_fetch".into(), ToolPolicy::Ask);
        assert!(child_tools(&specs, &ask, ChildProfile::Web, true).is_empty(), "web_search/web_fetch en ask : rien");
        // Sensible sans exception (`sensitiveAutoAllowed`) : ramené à `ask`, jamais remis, même réglé `auto`.
        let mut sens = specs.clone();
        for s in &mut sens {
            if s.name == "web_search" || s.name == "list_spaces" {
                s.sensitive_auto_allowed = false;
                s.sensitive = true;
            }
        }
        let auto =
            BTreeMap::from([("web_search".to_owned(), ToolPolicy::Auto), ("list_spaces".into(), ToolPolicy::Auto)]);
        assert!(!child_tools(&sens, &auto, ChildProfile::Web, true).contains_key("web_search"));
        assert!(!child_tools(&sens, &auto, ChildProfile::Synco, true).contains_key("list_spaces"));
        assert!(child_tools(&specs, &policy, ChildProfile::Web, false).is_empty(), "socket web non monté");
        assert!(child_tools(&specs, &policy, ChildProfile::Analyst, true).is_empty());
        for never in EXCLUDED_TOOLS {
            assert!(!synco.contains_key(never) && !web.contains_key(never), "{never}");
        }
        // Un manifeste sans `web_search` (pas de `webAllowed`) : aucun outil web même pour le profil `web`.
        let no_web: Vec<ToolSpec> = specs.iter().filter(|s| !WEB_TOOLS.contains(&s.name.as_str())).cloned().collect();
        assert!(child_tools(&no_web, &policy, ChildProfile::Web, true).is_empty());
    }

    fn ctx(profile: ChildProfile) -> RouteCtx {
        let tools =
            child_tools(&manifest(), &BTreeMap::from([("rename_task".to_owned(), ToolPolicy::Auto)]), profile, true);
        RouteCtx {
            session_id: S.into(),
            profile,
            refs: refs(&["thread:t1", "space:s1"]),
            tools,
            cdn: true,
            provider: "openai".into(),
        }
    }

    /// Contrat worker ↔ superviseur (L17-sub-rt-2, hypothèse 2) : toute requête que la liste fermée **du worker
    /// enfant** laisse partir (`api::ChildScope`) est admise ici ; l'enfant n'émet donc jamais une requête qui le
    /// ferait tuer. Matrice : profils, relais `cdn`, fournisseur, ressources dans et hors des `refs`, formes voisines.
    #[test]
    fn le_worker_enfant_n_emet_jamais_une_route_tuee() {
        use HttpMethod::{Get, Patch, Post, Put};
        use synco_ai_runtime_worker::api::ChildScope;
        let p = |rest: &str| format!("/api/runtime/v1/{rest}");
        let routes: Vec<(HttpMethod, String)> = [
            (Get, "conversations/sess1/tools"),
            (Get, "conversations/sess1/tools?x=1"),
            (Get, "conversations/autre/tools"),
            (Post, "conversations/sess1/tools/rename_task/execute"),
            (Post, "conversations/sess1/tools/delete_task/execute"),
            (Post, "conversations/sess1/tools/rename_task/execute?x=1"),
            (Get, "e2ee/threads/t1/messages"),
            (Get, "e2ee/threads/t1/messages?limit=5&before=m1"),
            (Get, "e2ee/threads/t2/messages"),
            (Post, "e2ee/threads/t1/messages"),
            (Get, "e2ee/messages/m1?limit=0"),
            (Patch, "e2ee/messages/m1"),
            (Post, "e2ee/files/f1/download"),
            (Get, "e2ee/search-index/workspace/s1"),
            (Get, "e2ee/search-index/workspace/s2"),
            (Post, "tickets/llm"),
            (Put, "conversations/sess1/transcript"),
            (Get, "conversations/sess1/memory"),
            (Get, "e2ee/members/keys"),
            (Get, "e2ee/threads/t1//messages"),
        ]
        .into_iter()
        .map(|(m, r)| (m, p(r)))
        .collect();
        let bodies: [&[u8]; 4] =
            [b"", br#"{"leaseEpoch":1,"args":{}}"#, br#"{"leaseEpoch":1,"args":{},"plan":{}}"#, b"{}"];
        for profile in [ChildProfile::Synco, ChildProfile::Web, ChildProfile::Analyst] {
            for (cdn, provider) in [(true, "openai"), (false, "gateway")] {
                for refs_list in [&["thread:t1", "space:s1"][..], &["space:s1"], &["thread:t1"], &[]] {
                    let c = RouteCtx {
                        provider: provider.into(),
                        refs: refs(refs_list),
                        cdn: cdn && profile == ChildProfile::Synco,
                        ..ctx(profile)
                    };
                    let scope = ChildScope {
                        session_id: S.into(),
                        synco: profile == ChildProfile::Synco,
                        threads: c.refs.threads.clone(),
                        spaces: c.refs.spaces.clone(),
                        cdn: c.cdn,
                        gateway: provider == "gateway",
                        tools: c.tools.keys().cloned().collect(),
                    };
                    for (m, path) in &routes {
                        for body in bodies {
                            if scope.check(*m, path, body).is_ok() {
                                let body = (!body.is_empty()).then_some(body);
                                assert_ne!(
                                    route_verdict(*m, path, body, &c),
                                    Verdict::Forbidden,
                                    "{profile:?} cdn={cdn} {provider} refs={refs_list:?} {m:?} {path}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Invariant §8 : une `signed_request` d'enfant hors liste fermée (06 §4.4) est refusée.
    #[test]
    fn liste_fermee_des_routes() {
        use HttpMethod::{Delete, Get, Patch, Post, Put};
        let c = ctx(ChildProfile::Synco);
        let p = |rest: &str| format!("/api/runtime/v1/{rest}");
        let args = br#"{"leaseEpoch":3,"args":{"taskId":"t"}}"#;
        assert_eq!(route_verdict(Get, &p(&format!("conversations/{S}/tools")), None, &c), Verdict::Manifest);
        assert_eq!(
            route_verdict(Post, &p(&format!("conversations/{S}/tools/rename_task/execute")), Some(args), &c),
            Verdict::Execute { name: "rename_task".into(), mutating: true }
        );
        assert_eq!(
            route_verdict(
                Post,
                &p(&format!("conversations/{S}/tools/list_spaces/execute")),
                Some(br#"{"leaseEpoch":3,"args":{}}"#),
                &c
            ),
            Verdict::Execute { name: "list_spaces".into(), mutating: false }
        );
        assert_eq!(
            route_verdict(Get, &p("e2ee/threads/t1/messages?limit=50&before=m1"), None, &c),
            Verdict::ReadThread("t1".into())
        );
        assert_eq!(route_verdict(Get, &p("e2ee/messages/m1?limit=0"), None, &c), Verdict::ReadMessage);
        assert_eq!(
            route_verdict(Post, &p("e2ee/files/f1/download"), Some(b"{\"leaseEpoch\":3}"), &c),
            Verdict::FileDownload
        );
        assert_eq!(route_verdict(Get, &p("e2ee/search-index/workspace/s1"), None, &c), Verdict::ReadIndex("s1".into()));
        let forbidden: Vec<(HttpMethod, String, Option<&[u8]>)> = vec![
            (Put, p(&format!("conversations/{S}/transcript")), Some(b"{}")),
            (Get, p(&format!("conversations/{S}")), None),
            (Post, p(&format!("conversations/{S}/status")), Some(b"{}")),
            (Post, p(&format!("conversations/{S}/lease")), Some(b"{}")),
            (Delete, p(&format!("conversations/{S}/lease")), None),
            (Get, p(&format!("conversations/{S}/inbox")), None),
            (Post, p(&format!("conversations/{S}/plans")), Some(b"{}")),
            (Get, p(&format!("conversations/{S}/plans/pl1")), None),
            (Post, p(&format!("conversations/{S}/artifacts")), Some(b"{}")),
            (Get, p(&format!("conversations/{S}/model-grants")), None),
            (Post, p(&format!("conversations/{S}/memory")), Some(b"{}")),
            // Mémoire de l'agent (15 §8) : la LECTURE des souvenirs est réservée au worker parent.
            (Get, p(&format!("conversations/{S}/memory")), None),
            (Get, p(&format!("conversations/{S}/memory?cursor=3a4b5c6d-7e8f-4a1b-9c2d-3e4f5a6b7c8d")), None),
            (Get, p("conversations/autre/memory"), None),
            (Post, p("delegations/d1/entries"), Some(b"{}")),
            (Post, p("e2ee/threads"), Some(b"{}")),
            (Post, p("e2ee/threads/t1/messages"), Some(b"{}")),
            (Patch, p("e2ee/messages/m1"), Some(b"{}")),
            (Post, p("e2ee/threads/t1/members"), Some(b"{}")),
            (Post, p("e2ee/threads/t1/key-envelope"), Some(b"{}")),
            (Get, p("e2ee/members/keys"), None),
            (Get, p("e2ee/key-chain/thread/t1"), None),
            (Post, p("e2ee/cdn/uploads"), Some(b"{}")),
            (Post, p("tickets/llm"), Some(b"{}")),
            // Autre conversation, outil non remis, outil `ask`, corps avec `plan` / `argsRefs`.
            (Get, p("conversations/autre/tools"), None),
            (Post, p(&format!("conversations/{S}/tools/create_task/execute")), Some(args)),
            (Post, p(&format!("conversations/{S}/tools/spawn_subagent/execute")), Some(args)),
            (
                Post,
                p(&format!("conversations/{S}/tools/rename_task/execute")),
                Some(br#"{"leaseEpoch":3,"args":{},"plan":{"planId":"p"}}"#),
            ),
            (
                Post,
                p(&format!("conversations/{S}/tools/rename_task/execute")),
                Some(br#"{"leaseEpoch":3,"args":{},"argsRefs":{}}"#),
            ),
            (Post, p(&format!("conversations/{S}/tools/rename_task/execute")), Some(b"pas du json")),
            // Ressources hors `refs`.
            (Get, p("e2ee/threads/t2/messages"), None),
            (Get, p("e2ee/search-index/workspace/s2"), None),
            // Variantes de chemin qu'Express routerait ailleurs.
            (Get, p(&format!("conversations/{S}/tools/")), None),
            (Get, p(&format!("conversations/{S}/TOOLS")), None),
            (Get, format!("/API/runtime/v1/conversations/{S}/tools"), None),
            (Get, p(&format!("conversations/{S}//tools")), None),
            (Get, p(&format!("conversations/{S}/./tools")), None),
            (Get, p(&format!("conversations/{S}/tools?x=1")), None),
            (Get, p("e2ee/threads/t1/../t2/messages"), None),
            (Get, p("e2ee/threads/%74%31/messages"), None),
            (Get, "https://ailleurs.example.com/api/runtime/v1/e2ee/threads/t1/messages".into(), None),
        ];
        for (m, path, body) in forbidden {
            assert_eq!(route_verdict(m, &path, body, &c), Verdict::Forbidden, "{m:?} {path}");
        }
        // Profils sans lecture Synco ; passerelle seulement pour le ticket LLM.
        for profile in [ChildProfile::Web, ChildProfile::Analyst] {
            let c = ctx(profile);
            assert_eq!(route_verdict(Get, &p("e2ee/threads/t1/messages"), None, &c), Verdict::Forbidden);
            assert_eq!(route_verdict(Get, &p("e2ee/search-index/workspace/s1"), None, &c), Verdict::Forbidden);
        }
        let mut g = ctx(ChildProfile::Analyst);
        g.provider = "gateway".into();
        assert_eq!(route_verdict(Post, &p("tickets/llm"), Some(b"{}"), &g), Verdict::Ticket);
        let mut no_cdn = ctx(ChildProfile::Synco);
        no_cdn.cdn = false;
        assert_eq!(route_verdict(Post, &p("e2ee/files/f1/download"), Some(b"{}"), &no_cdn), Verdict::Forbidden);
    }

    #[test]
    fn reponses_filtrees() {
        let c = ctx(ChildProfile::Synco);
        // `find_tools` (15 §2.4) : permis à l'enfant `synco`, réponse bornée à ses outils.
        assert!(c.tools.contains_key(FIND_TOOLS));
        assert!(!ctx(ChildProfile::Web).tools.contains_key(FIND_TOOLS), "profil web : outils web seulement");
        let found = br#"{"ok":true,"data":{"tools":[{"name":"rename_task"},{"name":"create_task"},{"name":"spawn_subagent"},{"name":"list_spaces"}]}}"#;
        let v: Value = serde_json::from_slice(&filter_found_tools(found, &c.tools)).unwrap();
        assert_eq!(
            v,
            json!({ "ok": true, "data": { "tools": [{ "name": "rename_task" }, { "name": "list_spaces" }] } })
        );
        let odd: Value = serde_json::from_slice(&filter_found_tools(br#"{"tools":[{"name":"x"}]}"#, &c.tools)).unwrap();
        assert_eq!(odd, json!({ "ok": true, "data": { "tools": [] } }));
        let err = br#"{"ok":false,"status":400,"message":"m"}"#;
        assert_eq!(filter_found_tools(err, &c.tools), err.to_vec());
        let m = br#"{"version":3,"tools":[{"name":"rename_task"},{"name":"create_task"},{"name":"spawn_subagent"}]}"#;
        let v: Value = serde_json::from_slice(&filter_manifest(m, &c.tools)).unwrap();
        assert_eq!(v, json!({ "version": 3, "tools": [{ "name": "rename_task" }] }));
        let old: Value = serde_json::from_slice(&filter_manifest(br#"[{"name":"create_task"}]"#, &c.tools)).unwrap();
        assert_eq!(old, json!([]));
        let msg = |t: &str| json!({ "message": { "id": "m1", "threadId": t }, "replies": [] }).to_string();
        assert!(response_covered(&Verdict::ReadMessage, msg("t1").as_bytes(), &c.refs));
        assert!(!response_covered(&Verdict::ReadMessage, msg("t2").as_bytes(), &c.refs));
        assert!(!response_covered(&Verdict::ReadMessage, b"{}", &c.refs));
        assert!(response_covered(&Verdict::FileDownload, br#"{"workspaceId":"s1"}"#, &c.refs));
        assert!(!response_covered(&Verdict::FileDownload, br#"{"workspaceId":"s2"}"#, &c.refs));
    }

    /// Invariant §8 : le 4ᵉ enfant simultané attend ; la moitié des places au plus pour les enfants.
    #[test]
    fn places_et_file_equitable() {
        assert!(can_start(2, 2, 1, 8));
        assert!(!can_start(3, 3, 1, 8), "4ᵉ enfant simultané de la conversation : en file");
        assert!(!can_start(0, 4, 1, 8), "au plus la moitié des places du runtime");
        assert!(!can_start(0, 3, 5, 8), "plafond global partagé avec les conversations");
        assert!(!can_start(0, 0, 0, 1), "runtime à une place : aucun enfant");
        let q = |u: &str, s: &str| QueueKey { user: u.into(), session: s.into() };
        let queue = vec![q("a", "sa"), q("a", "sa"), q("a", "sa2"), q("b", "sb"), q("c", "sc")];
        let none = |_: &str| 0;
        assert_eq!(pick_next(&queue, &none, None), Some(0));
        assert_eq!(pick_next(&queue, &none, Some("a")), Some(3), "tourniquet : b après a");
        assert_eq!(pick_next(&queue, &none, Some("b")), Some(4));
        assert_eq!(pick_next(&queue, &none, Some("c")), Some(0), "retour au premier utilisateur");
        // La conversation `sa` est pleine : la demande suivante de `a` (autre conversation) passe.
        let full = |s: &str| if s == "sa" { MAX_CONCURRENT_PER_PARENT } else { 0 };
        assert_eq!(pick_next(&queue, &full, None), Some(2));
        assert_eq!(pick_next(&[], &none, None), None);
    }

    #[test]
    fn accords_de_modele() {
        let (u, s) = ("user1", S);
        let resp: ModelGrantsResponse = serde_json::from_value(json!({ "grants": [
            { "id": "g1", "provider": "mistral", "modelId": "large", "scope": "once", "sessionId": s, "userId": u },
            { "id": "g2", "provider": "mistral", "modelId": "small", "scope": "always", "sessionId": null, "userId": u },
            { "id": "g3", "provider": "openai", "modelId": "large", "scope": "conversation", "sessionId": s, "userId": u },
            { "id": "g4", "provider": "mistral", "modelId": "large", "scope": "conversation", "sessionId": s, "userId": u },
            { "id": "g5", "provider": "mistral", "modelId": "large", "scope": "forever", "sessionId": s, "userId": u },
            { "id": "a|b", "provider": "mistral", "modelId": "large", "scope": "always", "userId": u },
        ] }))
        .unwrap();
        // Fournisseur ET modèle exacts ; accords réutilisables avant `once` ; portée inconnue ignorée.
        assert_eq!(usable_grants(&resp, s, u, "mistral", "large"), vec![("g4".into(), false), ("g1".into(), true)]);
        assert!(usable_grants(&resp, s, u, "mistral", "medium").is_empty());
        // Portée recomparée, échec fermé (relecture L17-sub-rt-1) : jamais l'accord d'une autre conversation ou d'un
        // autre utilisateur, ni un `always` lié à une conversation, ni un accord sans propriétaire (API ancienne).
        let scoped: ModelGrantsResponse = serde_json::from_value(json!({ "grants": [
            { "id": "o1", "provider": "mistral", "modelId": "large", "scope": "once", "sessionId": "autre", "userId": u },
            { "id": "o2", "provider": "mistral", "modelId": "large", "scope": "conversation", "sessionId": s, "userId": "autre" },
            { "id": "o3", "provider": "mistral", "modelId": "large", "scope": "always", "sessionId": s, "userId": u },
            { "id": "o4", "provider": "mistral", "modelId": "large", "scope": "always", "sessionId": null },
            { "id": "o5", "provider": "mistral", "modelId": "large", "scope": "conversation" },
            { "id": "o6", "provider": "mistral", "modelId": "large", "scope": "once", "userId": u },
            { "id": "ok", "provider": "mistral", "modelId": "large", "scope": "always", "userId": u },
        ] }))
        .unwrap();
        assert_eq!(usable_grants(&scoped, s, u, "mistral", "large"), vec![("ok".into(), false)]);
        assert_eq!(usable_grants(&scoped, s, "autre", "mistral", "large"), vec![("o2".into(), false)]);
        let policy: LlmPolicy = serde_json::from_value(json!({
            "orgId": "o", "defaultProvider": "openai", "reasoningEffort": "medium",
            "providers": [{ "id": "openai", "modelId": "m" }, { "id": "mistral", "modelId": "large", "lightModelId": "small" }],
            "runtime": { "enabled": true, "maxDelegationDays": 7, "toolPolicy": {}, "limits": { "maxStepsPerTurn": 1,
                "maxTokensPerConversation": 1, "maxTokensPerTurn": 1, "maxTurnDurationSecs": 1, "maxOutputTokensPerCall": 1 } }
        }))
        .unwrap();
        assert!(model_listed(Some(&policy), true, "mistral", "small"));
        assert!(!model_listed(Some(&policy), false, "mistral", "small"), "non configuré dans le runtime");
        assert!(!model_listed(Some(&policy), true, "mistral", "libre"), "hors de la liste de l'admin");
        assert!(!model_listed(Some(&policy), true, "gemini", "m"), "fournisseur non activé");
        assert!(!model_listed(Some(&policy), true, "personal:p1", "m"), "jamais un fournisseur personnel");
        assert!(!model_listed(None, true, "mistral", "small"));
    }

    /// Un flot de `delta` qui remplit le canal du parent ne fait jamais perdre `done` / `failed` : l'évènement
    /// terminal attend une place (l'ancien `try_send` le perdait).
    #[tokio::test]
    async fn evenement_terminal_jamais_perdu() {
        let (tx, mut rx) = mpsc::channel::<ToWorker>(4);
        for _ in 0..10 {
            send_event(&tx, "c1", "delta", json!({ "text": "x" }));
        }
        assert!(tx.try_send(event("c1", "done", json!({}))).is_err(), "canal plein : try_send perdrait `done`");
        let reader = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut kinds = Vec::new();
            while let Some(ToWorker::Json(SupervisorMsg::ChildEvent(e))) = rx.recv().await {
                kinds.push(e.kind);
                if kinds.len() == 6 {
                    break;
                }
            }
            kinds
        });
        assert!(send_terminal(&tx, "c1", "done", json!({ "result": "r" })).await);
        fail(&tx, "c1", "failed", json!({})).await;
        let kinds = reader.await.unwrap();
        assert_eq!(kinds, ["delta", "delta", "delta", "delta", "done", "failed"]);
    }

    /// `usage` d'un enfant : somme = tokens du compteur du mandataire, quelle que soit la déclaration de l'enfant.
    #[test]
    fn usage_d_apres_le_compteur() {
        assert_eq!(split_usage(300, 0, 0), (300, 0), "rien de déclaré : tout en entrée");
        assert_eq!(split_usage(300, 200, 100), (200, 100));
        let (p, c) = split_usage(300, 1, u64::MAX);
        assert_eq!(p.saturating_add(c), 300, "déclaration énorme : somme bornée au compteur");
        assert_eq!(split_usage(0, 1_000_000, 1_000_000), (0, 0), "rien facturé : rien signalé");
        let meter = TokenMeter::new("t", 1_000, 1_000, 60);
        let mut u = UsageTrack { declared: (9_999_999, 9_999_999), ..UsageTrack::default() };
        assert_eq!(u.next(&meter), None, "l'enfant déclare, le mandataire n'a rien facturé");
        meter.charge(120);
        u.declared = (10_000_000, 10_000_010);
        let (p, c) = u.next(&meter).unwrap();
        assert_eq!(p.saturating_add(c), 120);
        assert_eq!(u.next(&meter), None);
    }

    /// 15 §6.7, PC151 : l'ensemble de modèles d'un enfant suit la politique courante ; un accord retiré est définitif.
    #[test]
    fn modeles_de_l_enfant_suivent_la_politique() {
        let policy = |providers: Value| -> LlmPolicy {
            serde_json::from_value(json!({
                "orgId": "o", "defaultProvider": "openai", "reasoningEffort": "medium", "providers": providers,
                "runtime": { "enabled": true, "maxDelegationDays": 7, "toolPolicy": {}, "limits": { "maxStepsPerTurn": 1,
                    "maxTokensPerConversation": 1, "maxTokensPerTurn": 1, "maxTurnDurationSecs": 1,
                    "maxOutputTokensPerCall": 1 } }
            }))
            .unwrap()
        };
        let full = policy(
            json!([{ "id": "openai", "modelId": "m", "strongModelId": "s" }, { "id": "mistral", "modelId": "l" }]),
        );
        let wanted = vec!["m".to_owned(), "s".to_owned()];
        assert_eq!(current_child_models(&full, true, "openai", &wanted, false), wanted);
        let no_strong = policy(json!([{ "id": "openai", "modelId": "m" }, { "id": "mistral", "modelId": "l" }]));
        assert_eq!(
            current_child_models(&no_strong, true, "openai", &wanted, false),
            ["m"],
            "palier retiré par l'admin"
        );
        let l = vec!["l".to_owned()];
        assert_eq!(current_child_models(&full, true, "mistral", &l, true), l);
        assert!(current_child_models(&full, false, "mistral", &l, true).is_empty(), "fournisseur non configuré");
        let no_mistral = policy(json!([{ "id": "openai", "modelId": "m" }]));
        assert!(current_child_models(&no_mistral, true, "mistral", &l, true).is_empty(), "fournisseur désactivé");
        let m = ChildModels {
            set: ModelSet::from(l.clone()),
            provider: "mistral".into(),
            wanted: l.clone(),
            grant: Some(true),
            revoked: Arc::default(),
        };
        m.sync(&no_mistral, true);
        assert!(m.set.snapshot().is_empty());
        m.sync(&full, true);
        assert_eq!(&*m.set.snapshot(), ["l".to_owned()], "fournisseur réactivé : de nouveau servi");
        m.revoke();
        m.sync(&full, true);
        assert!(m.set.snapshot().is_empty(), "accord retiré : jamais rétabli par la politique");
    }

    fn test_init() -> Init {
        Init {
            session_id: S.into(),
            user_id: "u1".into(),
            org_id: "o1".into(),
            runtime_id: "rt1".into(),
            auth_id: "a1".into(),
            lease_epoch: 1,
            api_base_url: "https://api.example.com".into(),
            llm: LlmConfig {
                provider: pipe::LlmProvider::Custom,
                model: "m".into(),
                base_url: String::new(),
                reasoning_effort: pipe::ReasoningEffort::Medium,
                pricing: None,
                context_tokens: None,
            },
            limits: pipe::WorkerLimits {
                max_steps_per_turn: 25,
                max_tokens_per_conversation: 2_000_000,
                max_tokens_per_turn: 300_000,
                max_turn_duration_secs: 1_800,
                max_output_tokens_per_call: 4_096,
                max_tool_result_bytes: 262_144,
                idle_shutdown_secs: 60,
            },
            tool_policy: BTreeMap::new(),
            log_level: "info".into(),
            plan: None,
            web: None,
            cdn_relay: false,
            delegation_id: None,
            role: None,
            child: None,
        }
    }

    fn parent_entry(epoch: u64) -> ParentEntry {
        let (tx, _rx) = mpsc::channel(4);
        ParentEntry {
            info: Arc::new(ParentInfo {
                epoch,
                user_id: "u1".into(),
                auth_id: "a1".into(),
                tx,
                init: test_init(),
                route: None,
                subagents_allowed: true.into(),
                web_allowed: false,
                granted_at: Instant::now(),
                cdn: false,
                max_per_turn: MAX_PER_TURN,
                max_strong_tokens: u64::MAX,
                strong_used: std::sync::atomic::AtomicU64::new(0),
            }),
            turn_count: 0,
            used: HashSet::new(),
            running: HashMap::new(),
            preparing: HashMap::new(),
        }
    }

    fn queued(child_id: &str, epoch: u64) -> Queued {
        let models = ChildModels {
            set: ModelSet::default(),
            provider: "openai".into(),
            wanted: Vec::new(),
            grant: None,
            revoked: Arc::default(),
        };
        Queued {
            key: QueueKey { user: "u1".into(), session: S.into() },
            child_id: child_id.into(),
            epoch,
            prepared: Box::new(Prepared {
                init: test_init(),
                keys: Vec::new(),
                spec: WorkerSpec {
                    session_id: S.into(),
                    user_id: "u1".into(),
                    resources: ResourceLimits { memory_max_bytes: 1, cpu_max_percent: 1, pids_max: 1 },
                    llm: None,
                    web: None,
                    cdn: None,
                    child: true,
                },
                ctx: ctx(ChildProfile::Analyst),
                meters: Vec::new(),
                model: "m".into(),
                tier: None,
                consume: Vec::new(),
                models,
            }),
        }
    }

    /// Un enfant mis en file par une époque du parent n'est jamais lancé sous une autre (bail perdu puis repris).
    #[test]
    fn file_liee_a_l_epoque_du_parent() {
        let mut reg = Registry::default();
        reg.parents.insert(S.into(), parent_entry(2));
        reg.queue.push(queued("vieux", 1));
        reg.queue.push(queued("neuf", 2));
        let (q, info, _kill) = reg.take_next(0, 8).expect("l'enfant de l'époque courante part");
        assert_eq!((q.child_id.as_str(), info.epoch), ("neuf", 2));
        assert_eq!(reg.queued_total(), 0, "l'entrée de l'ancienne époque est jetée");
        assert_eq!(reg.running_of(S), 1);
        assert!(!reg.parents[S].running.contains_key("vieux"));
        // `max_workers` = 1 : aucune place d'enfant, rien ne part (l'échéance de la file le fera échouer).
        let mut reg = Registry::default();
        reg.parents.insert(S.into(), parent_entry(2));
        reg.queue.push(queued("c", 2));
        assert!(reg.take_next(0, 1).is_none());
        assert_eq!(reg.queued_total(), 1);
    }

    /// 15 §2.5 : 8 enfants **par tour** ; une attente en cours de tour ne remet pas le compte à zéro.
    #[test]
    fn compte_du_tour_remis_a_zero_a_la_fin_reelle_seulement() {
        let mut reg = Registry::default();
        reg.parents.insert(S.into(), parent_entry(1));
        let count = |r: &Registry| r.parents[S].turn_count;
        reg.parents.get_mut(S).unwrap().turn_count = 8;
        for mid_turn in ["running", "awaiting_user", "awaiting_confirmation", "awaiting_key", "inconnu"] {
            reg.on_status(S, mid_turn);
            assert_eq!(count(&reg), 8, "{mid_turn} : le tour continue");
        }
        reg.on_status(S, "idle");
        assert_eq!(count(&reg), 0, "fin du tour");
        for end in ["failed", "cancelled"] {
            reg.parents.get_mut(S).unwrap().turn_count = 3;
            reg.on_status(S, end);
            assert_eq!(count(&reg), 0, "{end}");
        }
        // Enfant encore en préparation : pas de remise à zéro.
        reg.parents.get_mut(S).unwrap().turn_count = 2;
        reg.parents.get_mut(S).unwrap().preparing.insert("c".into(), false);
        reg.on_status(S, "idle");
        assert_eq!(count(&reg), 2);
    }

    #[test]
    fn resultat_borne() {
        assert_eq!(bound_text("court", 10), "court");
        let long = "é".repeat(MAX_RESULT_BYTES);
        let b = bound_text(&long, MAX_RESULT_BYTES);
        assert!(b.len() <= MAX_RESULT_BYTES && b.ends_with("tronqué par le superviseur]"));
        let ok = json!([{ "kind": "task.create" }]);
        assert_eq!(bound_proposals(&ok), Some(ok.clone()));
        let many = Value::Array(vec![json!({}); MAX_PROPOSALS + 1]);
        assert_eq!(bound_proposals(&many), None);
        let big = json!([{ "x": "y".repeat(MAX_PROPOSALS_BYTES) }]);
        assert_eq!(bound_proposals(&big), None);
        assert_eq!(bound_proposals(&json!("texte")), None);
    }
    fn strong_models() -> TierModels {
        TierModels { light: "l".into(), main: "m".into(), strong: "s".into() }
    }

    fn capped(max: u64) -> ParentInfo {
        let mut info = Arc::try_unwrap(parent_entry(1).info).ok().unwrap();
        info.max_strong_tokens = max;
        info
    }

    /// D4 : le plafond `strong` du tour est tenu par le superviseur, nourri par les `usage` des enfants ; atteint,
    /// `strong` redescend à `main` (15 §6.8). Échoue si `prepare` repasse `u64::MAX` au routeur.
    #[test]
    fn plafond_strong_du_tour_tenu_par_le_superviseur() {
        let info = capped(1_000);
        let models = strong_models();
        let high = |info: &ParentInfo| {
            route_child(info, &models, ChildProfile::Synco, Difficulty::High, 10, pipe::ReasoningEffort::Medium)
        };
        assert_eq!(high(&info).tier, Tier::Strong);
        // Seuls les tokens du palier `strong` comptent.
        info.note_child_usage(Some(Tier::Main), 5_000, 5_000);
        info.note_child_usage(None, 5_000, 5_000);
        assert_eq!(info.strong_tokens_left(), 1_000);
        info.note_child_usage(Some(Tier::Strong), 600, 300);
        assert_eq!(info.strong_tokens_left(), 100);
        assert_eq!(high(&info).tier, Tier::Strong, "il reste de la place");
        info.note_child_usage(Some(Tier::Strong), 80, 40);
        assert_eq!(info.strong_tokens_left(), 0);
        let r = high(&info);
        assert_eq!((r.tier, r.model.as_str()), (Tier::Main, "m"), "plafond atteint : main, sans erreur");
    }

    /// Champ absent (API ancienne) : aucun plafond, comportement d'avant.
    #[test]
    fn sans_plafond_servi_strong_reste_disponible() {
        let info = capped(u64::MAX);
        info.note_child_usage(Some(Tier::Strong), 50_000_000, 50_000_000);
        assert!(info.strong_tokens_left() > 0);
        let r = route_child(
            &info,
            &strong_models(),
            ChildProfile::Synco,
            Difficulty::High,
            10,
            pipe::ReasoningEffort::Medium,
        );
        assert_eq!(r.tier, Tier::Strong);
    }

    /// Le compteur du tour repart de zéro à la fin réelle du tour, pas avant.
    #[test]
    fn le_compteur_strong_repart_a_zero_a_la_fin_du_tour() {
        let mut reg = Registry::default();
        reg.parents.insert("s1".into(), parent_entry(1));
        let info = Arc::clone(&reg.parents["s1"].info);
        info.note_child_usage(Some(Tier::Strong), 70, 30);
        reg.on_status("s1", "running");
        assert_eq!(info.strong_used.load(std::sync::atomic::Ordering::SeqCst), 100, "tour en cours");
        reg.on_status("s1", "idle");
        assert_eq!(info.strong_used.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
