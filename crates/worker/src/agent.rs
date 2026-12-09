//! Boucle d'agent **durable** d'une conversation (lot L07), équivalente à `aiTurnRunner.ts` :
//!
//! - chaque étape est enregistrée **chiffrée** dans l'API (`PUT …/transcript`, `rev`, `leaseEpoch`),
//!   les deltas partent en direct aux clients (évènements chiffrés, [`crate::events`]) ;
//! - boîte de réception dédupliquée par `id` (06 §3) : messages pris en compte à l'étape suivante,
//!   décisions (`confirm`, `answer`, `upload`), annulation (08 §4) ;
//! - politique D5 (`auto` / `ask` / `deny`), outils interactifs (`awaiting_user`), clé manquante
//!   (`awaiting_key`) ; le worker s'arrête pendant une attente (P3) ;
//! - **écriture anticipée** `executing` avant tout outil mutant ; à la reprise, un outil mutant
//!   `executing` n'est **jamais** relancé (`unknown_outcome` + évènement `tool_unknown_outcome`,
//!   08 §5) ;
//! - plafonds D6 de `init.limits` ; métriques sans contenu ; bail renouvelé toutes les 20 s.
//!
//! Aucun contenu n'est journalisé : les `log` ne portent que des codes et des nombres.

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use runtime_protocol::pipe::{
    self, DoneMsg, DoneReason, HttpMethod, InboxAckMsg, LlmProvider, LogMsg, NeedKeyMsg, PipeError, ShutdownMsg,
    StatusMsg, WorkerMsg,
};
use serde_json::{Value, json};
use synco_e2ee::session::{self, ANSWER_MESSAGE_ID};
use synco_e2ee::{OsRandom, RandomSource, SymmetricKey};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

mod child;
mod compaction;
mod memory_inject;
mod plan_run;
mod send_file;
mod steps;
mod subagent;

use crate::api::{Api, ApiResponse, PREFIX};
use crate::events::Emitter;
use crate::history;
use crate::link::{self, Control, Link};
use crate::metrics::Counters;
use crate::provider::{
    self, ChatMessage, ChatRequest, ChatToolCall, FinishReason, LlmAdapter, LlmError, LlmEvent, ToolDef, Usage,
};
use crate::tools::agent::steps::UPDATE_STEPS;
use crate::tools::{self, Decision, Outcome, ToolCtx, ToolSpec, files, web};
use crate::transcript::{self, Message, PendingToolCall, Role, ToolCall, ToolStatus};

/// Résultat d'un outil dont l'exécution a été interrompue (08 §5, texte exact de la spec).
pub use crate::tools::UNKNOWN_OUTCOME_NOTE;

/// Outil qui lance un sous-agent (15 §2.2) : jamais relancé automatiquement à la reprise (G6).
pub const SPAWN_SUBAGENT: &str = "spawn_subagent";
/// Refus de l'utilisateur (même texte que `aiTurnRunner.ts`).
pub const REJECTED_BY_USER: &str = "Action refusée par l'utilisateur.";
/// Plafond de `consumedInbox` par écriture (04 §4.2).
const MAX_CONSUMED_PER_WRITE: usize = 200;

/// Réglages (les valeurs par défaut sont celles de la spec ; les tests les raccourcissent).
#[derive(Debug, Clone)]
pub struct AgentOptions {
    /// Délais entre les essais d'un appel au fournisseur (08 §6 : 1 s, 4 s, 16 s).
    pub retry_delays: Vec<Duration>,
    /// Renouvellement du bail (06 §8 : 20 s).
    pub lease_renew: Duration,
    /// Métriques périodiques (06 §4 : 10 s).
    pub metrics_every: Duration,
    /// Attente d'une clé demandée au superviseur (`need_key`) avant `awaiting_key`.
    pub need_key_wait: Duration,
    /// Délais avant chacun des 3 nouveaux essais d'une action d'agent sur `429` (12 §8.7 : 1, 2, 4 s,
    /// ± 20 %).
    pub rate_limit_delays: Vec<Duration>,
}

impl Default for AgentOptions {
    fn default() -> Self {
        Self {
            retry_delays: vec![Duration::from_secs(1), Duration::from_secs(4), Duration::from_secs(16)],
            lease_renew: Duration::from_secs(20),
            metrics_every: Duration::from_secs(10),
            need_key_wait: Duration::from_secs(2),
            rate_limit_delays: vec![Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(4)],
        }
    }
}

/// Arrêt anticipé de la boucle.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stop {
    /// Le pipe est fermé.
    Pipe,
    /// Le bail n'est plus à nous : plus aucune écriture.
    LeaseLost,
    /// Erreur non récupérable : `failed` avec ce code (08 §6).
    Fatal(&'static str),
}

impl From<link::LinkError> for Stop {
    fn from(_: link::LinkError) -> Self {
        Self::Pipe
    }
}

impl From<crate::events::EmitError> for Stop {
    fn from(e: crate::events::EmitError) -> Self {
        match e {
            crate::events::EmitError::Closed => Self::Pipe,
            crate::events::EmitError::Encode => Self::Fatal("internal"),
        }
    }
}

/// Fin d'un tour ou d'une étape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// Continuer (appel suivant au modèle).
    Continue,
    /// Attente d'un humain ou d'une clé : le worker s'arrête.
    Awaiting,
    /// Tour terminé (`idle`).
    Idle,
    /// Conversation en échec.
    Failed,
    /// Annulée.
    Cancelled,
    /// Arrêt demandé : état enregistré, reprise par un prochain worker.
    Shutdown,
}

/// Ce que la boîte de réception a apporté.
#[derive(Debug, Default)]
struct Absorbed {
    run_model: bool,
    cancelled: bool,
}

/// Message assistant en cours de génération (pour `snapshot`).
#[derive(Default)]
struct Live {
    id: String,
    text: String,
    thinking: String,
}

fn uuid() -> String {
    let mut b = [0u8; 16];
    let _ = OsRandom.fill(&mut b);
    runtime_protocol::ids::uuid_v4_from_bytes(b)
}

fn call_id() -> String {
    let mut b = [0u8; 12];
    let _ = OsRandom.fill(&mut b);
    format!("call_{}", synco_e2ee::encoding::hex(&b))
}

fn now() -> String {
    crate::time::now_iso8601()
}

/// Lance la boucle d'agent sur le pipe `io` jusqu'à la fin du worker.
pub async fn run<S>(io: S, llm_socket: Option<PathBuf>, opts: AgentOptions) -> Result<DoneReason, PipeError>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let Some((link, init, ctl)) = link::connect(io).await? else { return Ok(DoneReason::Shutdown) };
    // Sous-agent (15 §2, 06 §3.4) : ni `CK`, ni historique, ni bail ; boucle courte de [`child`].
    if init.role == Some(pipe::WorkerRole::Child) {
        return Ok(child::run(link, init, ctl, llm_socket, opts).await);
    }
    let Some(ck) = link.with_keys(|k| k.conv()) else {
        // Sans `CK`, rien ne peut être lu ni écrit : échec sans contenu.
        let api = Api::new(link.clone(), &init.session_id);
        let body = json!({ "leaseEpoch": init.lease_epoch, "status": "failed", "error": "internal" });
        let _ = api.conv(HttpMethod::Post, "/status", Some(&body)).await;
        let _ = api.conv(HttpMethod::Delete, "/lease", Some(&json!({ "leaseEpoch": init.lease_epoch }))).await;
        let _ = link.send(log("error", "conv_key_missing", &[])).await;
        let _ = link.send(WorkerMsg::Done(DoneMsg { reason: DoneReason::Failed })).await;
        return Ok(DoneReason::Failed);
    };
    let mut agent = Agent::new(link, init, ck, ctl, llm_socket, opts);
    let reason = agent.run().await;
    Ok(reason)
}

fn log(level: &str, code: &str, fields: &[(&str, Value)]) -> WorkerMsg {
    WorkerMsg::Log(LogMsg {
        level: level.into(),
        code: code.into(),
        fields: fields.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect(),
    })
}

struct Agent {
    link: Link,
    api: Api,
    init: pipe::Init,
    ck: SymmetricKey,
    em: Emitter,
    ctl: mpsc::Receiver<Control>,
    socket: Option<PathBuf>,
    adapter: Arc<dyn LlmAdapter>,
    opts: AgentOptions,
    specs: Vec<ToolSpec>,
    llm_tools: Vec<ToolDef>,
    messages: Vec<Message>,
    saved_len: usize,
    rev: u64,
    status: String,
    error: Option<&'static str>,
    pending: Option<PendingToolCall>,
    awaiting_key: Option<String>,
    consumed: Vec<String>,
    seen: HashSet<String>,
    queue: VecDeque<(String, Value)>,
    events: Vec<Value>,
    conv_tokens: u64,
    counters: Counters,
    ticket: Option<(String, Instant)>,
    /// Le dernier ticket a été refusé : fournisseur non configuré (Q30).
    not_configured: bool,
    live: Option<Live>,
    /// Plan en cours (reconstruit à chaque reprise depuis `PlanView`, [`plan_run`]).
    plan: Option<plan_run::PlanSt>,
    /// Messages arrivés pendant un plan accepté : traités après la fermeture de `propose_actions`.
    deferred: VecDeque<(String, Value)>,
    /// Motif du dernier refus de plan (`plan_decision` `reject`).
    plan_reject_reason: Option<String>,
    shutdown: Option<ShutdownMsg>,
    lease_lost: Arc<AtomicBool>,
    last_metrics: Instant,
    /// Socket du proxy `web` (`init.web.available`, à côté de `llm.sock`), fermé dès un `web_unavailable`.
    web_socket: Option<PathBuf>,
    /// Socket du relais `cdn` (`init.cdnRelay`, à côté de `llm.sock`) : lecture des fichiers d'espace.
    cdn_socket: Option<PathBuf>,
    /// Noms des membres pour la garde de fuite (`GET …/web-guard/names`, lus une fois par worker).
    web_names: Option<Vec<String>>,
    /// Pas de nouvel essai de compactage tant que l'historique n'a pas atteint cette taille (échec ou coupe impossible).
    compaction_retry_at: usize,
    /// Sous-agents lancés dans le tour (8 au plus, 15 §2.5).
    subagents_in_turn: u64,
    /// Tokens des sous-agents du tour, imputés au tour du parent (15 §6.8).
    child_turn_tokens: u64,
    /// Souvenirs de l'utilisateur lus avec `MK` (15 §4), en mémoire seulement (L17-mem-rt).
    memory: crate::memory::Cache,
}

impl Agent {
    fn new(
        link: Link,
        init: pipe::Init,
        ck: SymmetricKey,
        ctl: mpsc::Receiver<Control>,
        socket: Option<PathBuf>,
        opts: AgentOptions,
    ) -> Self {
        let api = Api::new(link.clone(), &init.session_id);
        let em = Emitter::new(link.clone(), ck.clone(), &init.session_id, init.lease_epoch);
        let adapter: Arc<dyn LlmAdapter> = Arc::from(provider::adapter_for(init.llm.provider));
        // Le socket `web` n'existe que si le superviseur l'a monté (bail `webAllowed`, `[web.search]` valide).
        let web_socket = init
            .web
            .as_ref()
            .filter(|w| w.available)
            .and(socket.as_ref())
            .map(|s| s.with_file_name(web::WEB_SOCKET_NAME));
        // Le socket `cdn` n'existe que si le superviseur l'a monté (`[cdn] base_url`).
        let cdn_socket =
            init.cdn_relay.then_some(()).and(socket.as_ref()).map(|s| s.with_file_name(files::CDN_SOCKET_NAME));
        Self {
            link,
            api,
            em,
            ck,
            ctl,
            socket,
            adapter,
            opts,
            specs: Vec::new(),
            llm_tools: Vec::new(),
            messages: Vec::new(),
            saved_len: 0,
            rev: 0,
            status: String::new(),
            error: None,
            pending: None,
            awaiting_key: None,
            consumed: Vec::new(),
            seen: HashSet::new(),
            queue: VecDeque::new(),
            events: Vec::new(),
            conv_tokens: 0,
            counters: Counters::default(),
            ticket: None,
            not_configured: false,
            live: None,
            plan: None,
            deferred: VecDeque::new(),
            plan_reject_reason: None,
            shutdown: None,
            lease_lost: Arc::new(AtomicBool::new(false)),
            last_metrics: Instant::now(),
            web_socket,
            cdn_socket,
            web_names: None,
            compaction_retry_at: 0,
            subagents_in_turn: 0,
            child_turn_tokens: 0,
            memory: crate::memory::Cache::default(),
            init,
        }
    }

    async fn run(&mut self) -> DoneReason {
        let renew = self.spawn_lease_renewal();
        let result = self.main().await;
        renew.abort();
        let reason = match result {
            Ok(r) => r,
            Err(Stop::Pipe) => {
                self.link.with_keys(crate::keys::KeyStore::clear);
                return DoneReason::Shutdown;
            }
            Err(Stop::LeaseLost) => {
                let _ = self.link.send(log("warn", "lease_lost", &[])).await;
                self.finish(DoneReason::Shutdown, false).await;
                return DoneReason::Shutdown;
            }
            Err(Stop::Fatal(code)) => {
                let _ = self.link.send(log("error", "worker_failed", &[("code", json!(code))])).await;
                self.fail_best_effort(code).await;
                DoneReason::Failed
            }
        };
        self.finish(reason, true).await;
        reason
    }

    /// Bail rendu (si encore détenu), clés effacées, `done`.
    async fn finish(&mut self, reason: DoneReason, release: bool) {
        self.send_metrics().await;
        if release && !self.lease_lost.load(Ordering::Relaxed) {
            let body = json!({ "leaseEpoch": self.init.lease_epoch });
            let _ = self.api.conv(HttpMethod::Delete, "/lease", Some(&body)).await;
        }
        self.link.with_keys(crate::keys::KeyStore::clear);
        let _ = self.link.send(WorkerMsg::Done(DoneMsg { reason })).await;
    }

    fn spawn_lease_renewal(&self) -> tokio::task::JoinHandle<()> {
        let api = self.api.clone();
        let epoch = self.init.lease_epoch;
        let every = self.opts.lease_renew;
        let lost = Arc::clone(&self.lease_lost);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let r = api.conv(HttpMethod::Post, "/lease", Some(&json!({ "leaseEpoch": epoch }))).await;
                match renewal_step(&r) {
                    Renewal::Lost => {
                        lost.store(true, Ordering::Relaxed);
                        return;
                    }
                    Renewal::PipeClosed => return,
                    Renewal::Continue => {}
                }
            }
        })
    }

    // ------------------------------------------------------------------
    // Démarrage, reprise
    // ------------------------------------------------------------------

    async fn main(&mut self) -> Result<DoneReason, Stop> {
        let head = self.api.conv(HttpMethod::Get, "", None).await?;
        if !head.ok() {
            return Err(self.classify_write_error(&head));
        }
        self.messages = transcript::decode_messages(
            &self.ck,
            &self.init.session_id,
            head.body.get("messages").unwrap_or(&Value::Null),
            transcript::Read::Strict,
        );
        self.saved_len = self.messages.len();
        self.rev = head.body.get("rev").and_then(Value::as_u64).unwrap_or(0);
        let start_status = head.body.get("status").and_then(Value::as_str).unwrap_or("idle").to_owned();
        self.status.clone_from(&start_status);
        self.pending = transcript::decode_pending(
            &self.ck,
            &self.init.session_id,
            head.body.get("pendingToolCall").unwrap_or(&Value::Null),
            transcript::Read::Strict,
        );
        self.awaiting_key = head.body.get("awaitingKey").and_then(Value::as_str).map(str::to_owned);
        self.conv_tokens = self
            .messages
            .iter()
            .filter_map(|m| m.usage.as_ref()?.get("totalTokens")?.as_u64())
            .fold(0u64, u64::saturating_add);
        if start_status == "running" {
            // Le worker précédent n'a pas fini proprement (bail expiré) : il ne pouvait pas l'écrire.
            self.events.push(json!({ "type": "lease_lost" }));
        }
        self.load_tools().await?;
        self.fetch_inbox().await?;
        let (rerun, regate, unknown) = self.recover();

        // Un résultat inconnu (ou un appel clos) est donné au modèle, qui décide de la suite (08 §5).
        let mut need_model = unknown > 0;
        // Plan en attente d'une reprise (décision, résultat de phase, fin, expiration) : l'état se
        // relit dans `PlanView` (12 §8.3), pas dans la boîte.
        let plan_work = self.pending_plan_id().is_some() && matches!(start_status.as_str(), "queued" | "running");
        let has_work =
            !self.queue.is_empty() || !rerun.is_empty() || !regate.is_empty() || !self.events.is_empty() || plan_work;
        if has_work && !plan_work {
            self.set_running().await?;
        }
        for id in rerun {
            match self.execute_existing(&id).await? {
                Flow::Continue => need_model = true,
                Flow::Awaiting => return Ok(DoneReason::Awaiting),
                other => return Ok(self.flow_reason(other)),
            }
        }
        for id in regate {
            match self.regate_existing(&id).await? {
                Flow::Continue => need_model = true,
                Flow::Awaiting => return Ok(DoneReason::Awaiting),
                other => return Ok(self.flow_reason(other)),
            }
        }
        // Avec une attente (rendue `pending` par la reprise, L20 SR1), la boucle réécrit l'état d'attente, jamais `idle`.
        if !has_work && start_status == "queued" && self.pending.is_none() {
            self.persist("idle", None).await?;
        }
        loop {
            let a = self.absorb().await?;
            if a.cancelled {
                self.cancel().await?;
                return Ok(DoneReason::Cancelled);
            }
            if self.shutdown.is_some() {
                return Ok(DoneReason::Shutdown);
            }
            need_model |= a.run_model;
            if !need_model && self.pending_plan_id().is_some() {
                match self.drive_plan().await? {
                    plan_run::PlanFlow::Awaiting => return Ok(DoneReason::Awaiting),
                    plan_run::PlanFlow::Closed => {
                        need_model = true;
                        continue;
                    }
                    plan_run::PlanFlow::Again => continue,
                }
            }
            if need_model {
                need_model = false;
                match self.turn().await? {
                    Flow::Idle | Flow::Continue => continue,
                    other => return Ok(self.flow_reason(other)),
                }
            }
            if let Some(p) = &self.pending {
                // Attente d'une décision : le worker s'arrête (P3), la décision relancera un worker.
                // Les éléments consommés entre-temps (décision périmée) sont écrits, avec l'état
                // d'attente (l'API a pu passer `queued` au dépôt).
                if !self.consumed.is_empty() || self.status == "queued" {
                    let status = if self.awaiting_key.is_some() {
                        "awaiting_key"
                    } else if p.interactive {
                        "awaiting_user"
                    } else {
                        "awaiting_confirmation"
                    };
                    self.persist(status, None).await?;
                }
                return Ok(DoneReason::Awaiting);
            }
            if !self.wait_for_work().await? {
                return Ok(if self.shutdown.is_some() { DoneReason::Shutdown } else { DoneReason::Idle });
            }
        }
    }

    const fn flow_reason(&self, f: Flow) -> DoneReason {
        match f {
            Flow::Awaiting => DoneReason::Awaiting,
            Flow::Failed => DoneReason::Failed,
            Flow::Cancelled => DoneReason::Cancelled,
            Flow::Shutdown => DoneReason::Shutdown,
            Flow::Idle | Flow::Continue => DoneReason::Idle,
        }
    }

    async fn load_tools(&mut self) -> Result<(), Stop> {
        let r = self.api.conv(HttpMethod::Get, "/tools", None).await?;
        if r.ok() {
            self.specs = tools::parse_manifest(&r.body);
        } else {
            self.link.send(log("warn", "tools_unavailable", &[("status", json!(r.status))])).await?;
        }
        self.llm_tools = tools::llm_tools(&self.specs, &self.init.tool_policy, self.init.plan.map(|p| p.mode));
        self.filter_web_tools();
        Ok(())
    }

    /// Outils web retirés de la liste donnée au modèle sans socket `web` (10 §4.2), et `web_fetch` seul
    /// quand `[web.fetch] enabled = false`.
    fn filter_web_tools(&mut self) {
        let available = self.web_socket.is_some();
        let fetch = self.init.web.as_ref().is_some_and(|w| w.fetch);
        self.llm_tools.retain(|t| match t.name.as_str() {
            web::WEB_SEARCH => available,
            web::WEB_FETCH => available && fetch,
            // Sans relais `cdn` (ou après sa fermeture), `read_file` reste à l'appareil.
            files::READ_FILE => self.cdn_socket.is_some(),
            _ => true,
        });
    }

    /// Socket `web` fermé (révocation, `feature.revoked`) : plus d'outil web pour ce worker.
    fn close_web(&mut self) {
        self.web_socket = None;
        self.filter_web_tools();
    }

    /// Noms des membres (une fois par worker) ; `None` : lecture impossible.
    async fn web_member_names(&mut self) -> Result<Option<Vec<String>>, Stop> {
        if let Some(n) = &self.web_names {
            return Ok(Some(n.clone()));
        }
        let r = self.api.conv(HttpMethod::Get, "/web-guard/names", None).await?;
        if !r.ok() {
            return Ok(None);
        }
        let names: Vec<String> = r
            .body
            .get("names")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .take(web::guard::NAMES_MAX)
            .map(str::to_owned)
            .collect();
        self.web_names = Some(names.clone());
        Ok(Some(names))
    }

    /// Garde de fuite et provenance d'un appel web `auto` (10 §4.4, PC93) : envoi, refus immédiat, ou
    /// confirmation avec le texte exact (jamais de réécriture).
    async fn web_gate(&mut self, idx: usize, tc: ToolCall, spec: ToolSpec) -> Result<Flow, Stop> {
        let precheck = if self.web_socket.is_none()
            || (tc.name == web::WEB_FETCH && !self.init.web.as_ref().is_some_and(|w| w.fetch))
        {
            web::Precheck::Refuse(web::UNAVAILABLE)
        } else {
            match (self.web_member_names().await?, web::guard::Guard::with_os_key()) {
                (Some(names), Ok(mut g)) => {
                    g.add_names(names.iter().map(String::as_str));
                    let specs = &self.specs;
                    let untrusted_of = |n: &str| specs.iter().find(|s| s.name == n).and_then(|s| s.untrusted.clone());
                    let h = web::scan(&self.messages, &tc.id, untrusted_of, &mut g);
                    web::precheck(&tc.name, &tc.arguments, &h, &g)
                }
                // Noms ou aléa indisponibles : la garde ne peut pas être faite, rien ne part.
                _ => web::Precheck::Refuse(web::UNAVAILABLE),
            }
        };
        match precheck {
            web::Precheck::Send => self.execute_existing(&tc.id).await,
            web::Precheck::Refuse(code) => {
                self.close_call(&tc.id, &tc.name, ToolStatus::Error, json!({ "error": code })).await?;
                self.persist("running", None).await?;
                Ok(Flow::Continue)
            }
            web::Precheck::Confirm { reasons, spans, .. } => {
                self.pending = Some(PendingToolCall {
                    id: tc.id.clone(),
                    name: tc.name.clone(),
                    args: tc.arguments.clone(),
                    category: spec.category.clone(),
                    mutating: spec.mutating,
                    interactive: false,
                    plan_id: None,
                    guard: Some(web::guard_plaintext(&reasons, &spans)),
                    nonce: crate::transcript::new_nonce(),
                    accepted: false,
                });
                let mid = self.messages.get(idx).map(|m| m.id.clone()).unwrap_or_default();
                self.em.tool_call(&mid, &tc, false).await?;
                self.persist("awaiting_confirmation", None).await?;
                self.push("AI_AWAITING_CONFIRMATION").await;
                Ok(Flow::Awaiting)
            }
        }
    }

    /// Reprise d'un appel web `executing` (L20 SR1) : jamais relancé tel quel, il repasse par [`Self::web_gate`].
    async fn regate_existing(&mut self, id: &str) -> Result<Flow, Stop> {
        let found = self
            .messages
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, m)| m.tool_calls.iter().find(|tc| tc.id == id).map(|tc| (i, tc.clone())));
        let Some((idx, tc)) = found else { return Ok(Flow::Continue) };
        match self.spec(&tc.name).cloned() {
            Some(spec) => self.web_gate(idx, tc, spec).await,
            // Outil sorti du manifeste : `execute_existing` le clôt (`Outil inconnu`), rien ne part.
            None => self.execute_existing(id).await,
        }
    }

    async fn fetch_inbox(&mut self) -> Result<(), Stop> {
        let mut after: Option<String> = None;
        for _ in 0..50 {
            let suffix = match &after {
                Some(a) => format!("/inbox?after={a}"),
                None => "/inbox".to_owned(),
            };
            let r = self.api.conv(HttpMethod::Get, &suffix, None).await?;
            if !r.ok() {
                return Err(self.classify_write_error(&r));
            }
            let items = r.body.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
            let n = items.len();
            for i in items {
                let (Some(id), Some(kind)) = (i.get("id").and_then(Value::as_str), i.get("kind").cloned()) else {
                    continue;
                };
                if !valid_inbox_id(id) {
                    continue;
                }
                after = Some(id.to_owned());
                let mut frame = i.get("payload").cloned().unwrap_or(Value::Null);
                match frame.as_object_mut() {
                    Some(o) => {
                        o.insert("t".into(), kind);
                    }
                    // Élément illisible : consommé sans effet.
                    None => frame = json!({ "t": "unreadable" }),
                }
                self.enqueue(id.to_owned(), frame);
            }
            if n < 100 {
                break;
            }
        }
        Ok(())
    }

    fn enqueue(&mut self, id: String, frame: Value) {
        if self.seen.insert(id.clone()) {
            self.queue.push_back((id, frame));
        }
    }

    fn enqueue_ws(&mut self, items: Vec<Value>) {
        for frame in items {
            if let Some(id) = inbox_id(&frame) {
                self.enqueue(id, frame);
            }
        }
    }

    /// Reprise (08 §5) : outils `executing` mutants jamais relancés (`unknown_outcome`) ; non mutants relancés
    /// seulement si leur politique effective est `auto` (les outils web repassent alors par la garde), sinon clos
    /// `tool_call_unverified` ; `accepted` relancés seulement avec le drapeau scellé de l'attente ; l'attente en cours
    /// non acceptée sous scellé redevient `pending`. Rend `(à relancer, à repasser par la garde web, clos)`.
    fn recover(&mut self) -> (Vec<String>, Vec<String>, usize) {
        let answered: HashSet<String> = self.messages.iter().filter_map(|m| m.tool_call_id.clone()).collect();
        // Statut et `mutating` d'un appel sont en clair dans l'historique (servis par l'API) : seul
        // le manifeste dit si l'outil est mutant, et seul `pendingToolCall` (arguments chiffrés sous
        // `CK`) autorise à relancer un appel mutant `accepted` (clé arrivée après `awaiting_key`).
        let mutating: std::collections::HashMap<String, bool> =
            self.specs.iter().map(|s| (s.name.clone(), s.mutating || s.may_mutate)).collect();
        let pending = self.pending.clone();
        let (specs, policy) = (&self.specs, &self.init.tool_policy);
        let mut rerun = Vec::new();
        let mut regate = Vec::new();
        let mut closed: Vec<(String, String, Value)> = Vec::new();
        for m in &mut self.messages {
            for tc in &mut m.tool_calls {
                if answered.contains(&tc.id) {
                    continue;
                }
                // G6 (15 §2.6, 08 §5.1 règle 2) : `spawn_subagent` est toujours repris comme un outil mutant
                // (`unknown_outcome`, jamais relancé), quoi que dise le manifeste servi (`mutating`, `mayMutate`).
                let is_mutating = tc.name == SPAWN_SUBAGENT || mutating.get(&tc.name).copied().unwrap_or(true);
                // L20 SR1 : « confirmé » seulement par le drapeau scellé de l'attente (`accepted`, posé par le worker
                // quand l'appel accepté n'attend plus qu'une clé) ; un statut `accepted` écrit par le serveur dans
                // l'historique (en clair) ne suffit jamais, même pour un outil non mutant (web).
                let confirmed = pending.as_ref().is_some_and(|p| p.id == tc.id && p.name == tc.name && p.accepted);
                // L20 SR1 (revue) : l'appel EST l'attente en cours, non acceptée sous scellé : quel que soit le statut
                // écrit en clair par le serveur (`executing`, `accepted`), il redevient en attente, rien n'est exécuté.
                let awaited = pending.as_ref().is_some_and(|p| p.id == tc.id && !p.accepted);
                // Échec fermé : seul un appel que la politique effective exécute sans confirmation (`auto` : ni `ask`,
                // ni sensible, ni interactif, ni refusé, ni inconnu) peut être relancé sans `accepted` scellé. Le
                // drapeau `mutating` du manifeste ne suffit jamais à autoriser une relance.
                let auto = matches!(tools::decide(specs.iter().find(|s| s.name == tc.name), policy), Decision::Auto);
                let web_call = web::is_web_tool(&tc.name);
                match tc.status {
                    ToolStatus::Executing | ToolStatus::Accepted if awaited => tc.status = ToolStatus::Pending,
                    ToolStatus::Executing | ToolStatus::Accepted if confirmed => rerun.push(tc.id.clone()),
                    ToolStatus::Executing if is_mutating => {
                        tc.status = ToolStatus::Error;
                        closed.push((
                            tc.id.clone(),
                            tc.name.clone(),
                            json!({ "error": "unknown_outcome", "note": UNKNOWN_OUTCOME_NOTE }),
                        ));
                    }
                    // Outil web `auto` : jamais relancé directement, il repasse par la garde (`web_gate`), qui envoie,
                    // refuse ou demande une confirmation sur le texte exact.
                    ToolStatus::Executing if auto && web_call => {
                        tc.status = ToolStatus::Pending;
                        regate.push(tc.id.clone());
                    }
                    ToolStatus::Executing if auto => rerun.push(tc.id.clone()),
                    ToolStatus::Executing | ToolStatus::Accepted => {
                        tc.status = ToolStatus::Error;
                        closed.push((tc.id.clone(), tc.name.clone(), json!({ "error": "tool_call_unverified" })));
                    }
                    _ => {}
                }
            }
        }
        let count = closed.len();
        for (id, name, result) in closed {
            let unknown = result.get("error").and_then(Value::as_str) == Some("unknown_outcome");
            let mut t = Message::new(uuid(), Role::Tool, now());
            t.tool_call_id = Some(id);
            t.tool_result = Some(result);
            self.messages.push(t);
            if unknown {
                self.events.push(unknown_event(&name));
            }
        }
        if self.pending.as_ref().is_some_and(|p| rerun.contains(&p.id)) {
            self.pending = None;
            self.awaiting_key = None;
        }
        (rerun, regate, count)
    }

    // ------------------------------------------------------------------
    // Écritures
    // ------------------------------------------------------------------

    fn classify_write_error(&self, r: &ApiResponse) -> Stop {
        match r.code() {
            Some("lease_conflict") => Stop::LeaseLost,
            Some(
                "auth_revoked" | "auth_expired" | "auth_invalid" | "out_of_scope" | "delegation_expired"
                | "delegation_revoked",
            ) => Stop::LeaseLost,
            _ => Stop::Fatal("internal"),
        }
    }

    /// `PUT …/transcript` : historique chiffré, statut, appel en attente, éléments consommés,
    /// évènements de journal. Rejoue une fois sur `rev_conflict` (titre modifié entre-temps).
    async fn persist(&mut self, status: &str, error: Option<&'static str>) -> Result<(), Stop> {
        self.persist_inner(status, error, None).await?.map_err(|_| Stop::Fatal("internal"))
    }

    /// [`Self::persist`], ou `POST …/plans` quand `plan` est donné (12 §12.2 : transcript chiffré et
    /// ligne du plan dans la même requête, statut `awaiting_confirmation` posé par l'API). Rend
    /// `Err(code)` si l'API refuse définitivement l'écriture d'un plan (`plan_exists`, forme).
    async fn persist_inner(
        &mut self,
        status: &str,
        error: Option<&'static str>,
        plan: Option<&Value>,
    ) -> Result<Result<(), String>, Stop> {
        if self.lease_lost.load(Ordering::Relaxed) {
            return Err(Stop::LeaseLost);
        }
        let sid = self.init.session_id.clone();
        let messages =
            transcript::encode_messages(&self.ck, &sid, &self.messages).map_err(|_| Stop::Fatal("internal"))?;
        let pending = match &self.pending {
            Some(p) => transcript::encode_pending(&self.ck, &sid, p).map_err(|_| Stop::Fatal("internal"))?,
            None => Value::Null,
        };
        let consumed: Vec<String> = self.consumed.iter().take(MAX_CONSUMED_PER_WRITE).cloned().collect();
        let events: Vec<Value> = self.events.iter().take(20).cloned().collect();
        let mut attempt = 0u32;
        loop {
            let mut body = json!({
                "leaseEpoch": self.init.lease_epoch,
                "baseRev": self.rev,
                "messages": messages,
                "pendingToolCall": pending,
                "consumedInbox": consumed,
            });
            match plan {
                Some(p) => crate::json_set(&mut body, "plan", p.clone()),
                None => crate::json_set(&mut body, "status", json!(status)),
            }
            if let Some(e) = error {
                crate::json_set(&mut body, "error", json!(e));
            }
            if status == "awaiting_key"
                && let Some(k) = &self.awaiting_key
            {
                crate::json_set(&mut body, "awaitingKey", json!(k));
            }
            if !events.is_empty() {
                crate::json_set(&mut body, "events", Value::Array(events.clone()));
            }
            let r = match plan {
                Some(_) => self.api.conv(HttpMethod::Post, "/plans", Some(&body)).await?,
                None => self.api.conv(HttpMethod::Put, "/transcript", Some(&body)).await?,
            };
            if r.ok() {
                self.rev = r.body.get("rev").and_then(Value::as_u64).unwrap_or(self.rev.saturating_add(1));
                break;
            }
            attempt = attempt.saturating_add(1);
            match r.code() {
                // Réponse perdue puis nouvel essai : le plan existe déjà, c'est notre écriture.
                Some("plan_exists") if plan.is_some() && attempt > 1 => {
                    let head = self.api.conv(HttpMethod::Get, "", None).await?;
                    if let Some(rev) = head.body.get("rev").and_then(Value::as_u64) {
                        self.rev = rev;
                    }
                    break;
                }
                Some(c @ ("plan_exists" | "invalid_body")) if plan.is_some() => return Ok(Err(c.to_owned())),
                Some("rev_conflict") if attempt <= 2 => {
                    let head = self.api.conv(HttpMethod::Get, "", None).await?;
                    if let Some(rev) = head.body.get("rev").and_then(Value::as_u64) {
                        self.rev = rev;
                    }
                }
                Some(c) if c.starts_with("relay_") && attempt <= 3 => {
                    tokio::time::sleep(Duration::from_millis(200u64.saturating_mul(u64::from(attempt)))).await;
                }
                _ => return Err(self.classify_write_error(&r)),
            }
        }
        self.saved_len = self.messages.len();
        self.events.drain(..events.len());
        let acked: Vec<String> = self.consumed.drain(..consumed.len()).collect();
        if !acked.is_empty() {
            self.link.send(WorkerMsg::InboxAck(InboxAckMsg { ids: acked })).await?;
        }
        self.error = error;
        self.set_local_status(status, error).await?;
        Ok(Ok(()))
    }

    /// `POST …/status` (changement d'état sans réécrire l'historique).
    async fn post_status(&mut self, status: &str, error: Option<&'static str>) -> Result<(), Stop> {
        let mut body = json!({ "leaseEpoch": self.init.lease_epoch, "status": status });
        if let Some(e) = error {
            crate::json_set(&mut body, "error", json!(e));
        }
        let events: Vec<Value> = self.events.iter().take(20).cloned().collect();
        if !events.is_empty() {
            crate::json_set(&mut body, "events", Value::Array(events.clone()));
        }
        let r = self.api.conv(HttpMethod::Post, "/status", Some(&body)).await?;
        if !r.ok() {
            return Err(self.classify_write_error(&r));
        }
        self.events.drain(..events.len());
        self.error = error;
        self.set_local_status(status, error).await
    }

    async fn set_local_status(&mut self, status: &str, reason: Option<&str>) -> Result<(), Stop> {
        if self.status != status {
            self.status = status.to_owned();
            self.em.status(status, reason).await?;
            self.link
                .send(WorkerMsg::Status(StatusMsg { status: status.into(), reason: reason.map(str::to_owned) }))
                .await?;
        }
        Ok(())
    }

    async fn set_running(&mut self) -> Result<(), Stop> {
        let dirty = self.messages.len() != self.saved_len || !self.events.is_empty() || !self.consumed.is_empty();
        if dirty {
            return self.persist("running", None).await;
        }
        if self.status == "running" {
            return Ok(());
        }
        self.post_status("running", None).await
    }

    async fn push(&self, kind: &str) {
        let _ = self.api.conv(HttpMethod::Post, "/push", Some(&json!({ "type": kind }))).await;
    }

    async fn send_metrics(&mut self) {
        self.last_metrics = Instant::now();
        let _ = self.link.send(WorkerMsg::Metrics(Box::new(self.counters.m))).await;
    }

    /// Dernier recours après une erreur fatale : statut `failed` (si le bail est encore à nous).
    async fn fail_best_effort(&mut self, code: &'static str) {
        if self.lease_lost.load(Ordering::Relaxed) {
            return;
        }
        let _ = self.em.error(code, None).await;
        let body = json!({ "leaseEpoch": self.init.lease_epoch, "status": "failed", "error": code });
        if let Ok(r) = self.api.conv(HttpMethod::Post, "/status", Some(&body)).await
            && r.ok()
        {
            let _ = self.set_local_status("failed", Some(code)).await;
            self.push("AI_FAILED").await;
        }
    }

    // ------------------------------------------------------------------
    // Boîte de réception
    // ------------------------------------------------------------------

    /// Traite un message de contrôle hors flux.
    async fn on_control(&mut self, c: Control) -> Result<(), Stop> {
        match c {
            Control::Inbox(items) => self.enqueue_ws(items),
            Control::Shutdown(s) => self.shutdown = Some(s),
            Control::Snapshot(id) => self.snapshot(&id).await?,
            // Évènement d'un enfant hors de son attente (enfant déjà clos) : sans effet.
            Control::Child(_) => {}
        }
        Ok(())
    }

    async fn snapshot(&mut self, request_id: &str) -> Result<(), Stop> {
        let mut msgs: Vec<Value> =
            self.messages.get(self.saved_len..).unwrap_or_default().iter().map(clear_message).collect();
        if let Some(l) = &self.live {
            let mut m = json!({ "id": l.id, "role": "assistant", "content": l.text, "createdAt": now() });
            if !l.thinking.is_empty() {
                crate::json_set(&mut m, "thinking", json!(l.thinking));
            }
            msgs.push(m);
        }
        let pending = self.pending.as_ref().map(clear_pending).unwrap_or(Value::Null);
        let state = json!({ "messages": msgs, "status": self.status, "pendingToolCall": pending });
        self.em.snapshot(request_id, self.rev, &state).await?;
        Ok(())
    }

    /// Lit sans attendre ce que le superviseur a envoyé, puis traite la file dans l'ordre de dépôt.
    async fn absorb(&mut self) -> Result<Absorbed, Stop> {
        while let Ok(c) = self.ctl.try_recv() {
            self.on_control(c).await?;
        }
        let mut out = Absorbed::default();
        while let Some((id, frame)) = self.queue.pop_front() {
            let t = frame.get("t").and_then(Value::as_str).unwrap_or_default().to_owned();
            if t == "cancel" {
                self.consumed.push(id);
                // PC70 : pendant un plan accepté, le `cancel` vaut `stop` du plan (l'API l'a déjà
                // arrêté) ; la conversation n'est pas annulée, `propose_actions` est clos avec le bilan.
                if self.plan_defers_message().await? {
                    continue;
                }
                out.cancelled = true;
                return Ok(out);
            }
            if t == "plan_result" {
                // Résultat de phase d'appareil : gardé dans la boîte jusqu'à la fermeture du plan.
                if self.on_plan_result(id, &frame).await? {
                    out.run_model = true;
                }
                continue;
            }
            if t == "message" && self.plan_defers_message().await? {
                // Plan accepté en cours : traité après la fermeture de `propose_actions` (12 §8.6).
                self.deferred.push_back((id, frame));
                continue;
            }
            self.consumed.push(id);
            match t.as_str() {
                "plan_decision" => {
                    if frame.get("decision").and_then(Value::as_str) == Some("reject") {
                        self.plan_reject_reason = frame
                            .get("reason")
                            .and_then(Value::as_str)
                            .filter(|r| *r == "plan_invalid")
                            .map(str::to_owned);
                    }
                }
                "message" => {
                    if self.accept_user_message(&frame).await? {
                        out.run_model = true;
                    }
                }
                "confirm" | "answer" | "upload" => match self.decision(&t, &frame).await? {
                    Some(Flow::Continue) => out.run_model = true,
                    Some(Flow::Awaiting) => {}
                    Some(_) => {}
                    None => self.em.error("stale_decision", None).await?,
                },
                _ => {}
            }
        }
        Ok(out)
    }

    /// Message utilisateur : devient tel quel un `StoredMessage` `user` (05 §6.2). Un appel en
    /// attente est clos (`superseded_by_user_message` ou `key_unavailable`, 08 §2).
    async fn accept_user_message(&mut self, frame: &Value) -> Result<bool, Stop> {
        let (Some(id), Some(content)) =
            (frame.get("id").and_then(Value::as_str), frame.get("content").and_then(Value::as_str))
        else {
            return Ok(false);
        };
        if self.messages.iter().any(|m| m.id == id) {
            // Déjà dans l'historique (reprise) : simplement consommé.
            return Ok(true);
        }
        // Préfixe réservé aux messages de compactage, que seul le worker écrit : jamais un message de l'utilisateur
        // (il passerait pour un résumé et ferait disparaître l'historique du contexte).
        if id.starts_with(history::COMPACTION_PREFIX) {
            self.link.send(log("warn", "inbox_reserved_id", &[])).await?;
            return Ok(false);
        }
        let Ok(text) = session::decrypt_field(&self.ck, &self.init.session_id, id, "content", content) else {
            self.link.send(log("warn", "inbox_unreadable", &[])).await?;
            return Ok(false);
        };
        if let Some(p) = self.pending.take() {
            let code =
                if self.awaiting_key.take().is_some() { "key_unavailable" } else { "superseded_by_user_message" };
            let status = if code == "key_unavailable" { ToolStatus::Error } else { ToolStatus::Rejected };
            self.close_call(&p.id, &p.name, status, json!({ "error": code })).await?;
        }
        let mut m = Message::new(
            id.to_owned(),
            Role::User,
            frame.get("createdAt").and_then(Value::as_str).unwrap_or_default().to_owned(),
        );
        if m.created_at.is_empty() {
            m.created_at = now();
        }
        m.content = Some(text);
        m.content_sealed = Some(content.to_owned());
        if let Some(a) = frame.get("attachments").filter(|a| a.as_str().is_some_and(|s| s.starts_with("gcm1:"))) {
            m.extra.insert("attachments".into(), a.clone());
        }
        self.messages.push(m);
        Ok(true)
    }

    /// Décision sur l'appel en attente. `None` : ne correspond à rien (`stale_decision`).
    async fn decision(&mut self, t: &str, frame: &Value) -> Result<Option<Flow>, Stop> {
        let Some(tcid) = frame.get("toolCallId").and_then(Value::as_str) else { return Ok(None) };
        let Some(p) = self.pending.clone().filter(|p| p.id == tcid) else { return Ok(None) };
        if p.plan_id.is_some() {
            // Un `confirm` visant `propose_actions` est consommé et ignoré (12 §9, `stale_decision`).
            return Ok(None);
        }
        match t {
            "confirm" if self.status == "awaiting_confirmation" || (!p.interactive && self.awaiting_key.is_none()) => {
                // L20 SR1 : seule une décision chiffrée sous `CK` pour cette attente (AAD
                // `sessionId:<toolCallId>:confirm:<nonce>`) compte, sans exception. Une trame en clair, d'une autre
                // attente ou en désaccord avec la décision affichée est consommée sans effet (`stale_decision`).
                let value = frame.get("value").and_then(Value::as_str);
                let Some(decision) = transcript::open_confirm(&self.ck, &self.init.session_id, tcid, &p.nonce, value)
                else {
                    self.link.send(log("warn", "confirm_unauthenticated", &[])).await?;
                    // `None` : `absorb` émet `error { code: "stale_decision" }` (05 §6.2.1).
                    return Ok(None);
                };
                if frame.get("decision").and_then(Value::as_str).is_some_and(|d| d != decision) {
                    return Ok(None);
                }
                self.pending = None;
                if decision == "accept" {
                    if let Some(tc) = self.find_call_mut(&p.id) {
                        tc.status = ToolStatus::Accepted;
                    }
                    self.execute_existing(&p.id).await.map(Some)
                } else {
                    // Refus d'un envoi web retenu par la garde : code machine (10 §4.4), le tour continue.
                    let code = if web::is_web_tool(&p.name) { web::REFUSED_BY_USER } else { REJECTED_BY_USER };
                    self.close_call(&p.id, &p.name, ToolStatus::Rejected, json!({ "error": code })).await?;
                    Ok(Some(Flow::Continue))
                }
            }
            "answer" if p.interactive && p.name == "ask_question" => {
                let value = frame.get("value").and_then(Value::as_str).unwrap_or_default();
                let field = format!("answer:{tcid}");
                let Ok(answer) =
                    session::decrypt_field(&self.ck, &self.init.session_id, ANSWER_MESSAGE_ID, &field, value)
                else {
                    return Ok(None);
                };
                self.pending = None;
                self.close_call(&p.id, &p.name, ToolStatus::Done, json!({ "answer": answer })).await?;
                Ok(Some(Flow::Continue))
            }
            // Carte d'accord d'un autre fournisseur ou modèle (PC156) : bloc ajouté, la sous-tâche repart ici.
            "answer" if p.interactive && p.name == tools::agent::model_access::REQUEST_MODEL_ACCESS => {
                // G6 : attente servie en clair ; seul un `spawn_subagent` encore en attente, sans résultat, repart.
                if !self.awaits_model_access(&p.id) {
                    return Ok(None);
                }
                let value = frame.get("value").and_then(Value::as_str).unwrap_or_default();
                let field = format!("answer:{tcid}");
                let Ok(answer) =
                    session::decrypt_field(&self.ck, &self.init.session_id, ANSWER_MESSAGE_ID, &field, value)
                else {
                    return Ok(None);
                };
                self.pending = None;
                self.resume_after_model_access(&p.id, &answer).await.map(Some)
            }
            "upload" if p.interactive && p.name == "request_image_upload" => {
                let r = frame.get("ref").and_then(Value::as_str).unwrap_or_default();
                self.pending = None;
                // La référence est recopiée dans une consigne au modèle : seulement un identifiant
                // (00 §3.2), jamais un texte arbitraire venu de la boîte.
                if !runtime_protocol::ids::is_identifier(r) {
                    self.close_call(&p.id, &p.name, ToolStatus::Error, json!({ "error": "invalid_upload_ref" }))
                        .await?;
                    return Ok(Some(Flow::Continue));
                }
                let result = json!({ "id": r, "note": format!("Utilise EXACTEMENT '{r}' pour le paramètre 'logo' de create_space.") });
                self.close_call(&p.id, &p.name, ToolStatus::Done, result).await?;
                Ok(Some(Flow::Continue))
            }
            _ => Ok(None),
        }
    }

    fn find_call_mut(&mut self, id: &str) -> Option<&mut ToolCall> {
        self.messages.iter_mut().rev().flat_map(|m| m.tool_calls.iter_mut()).find(|tc| tc.id == id)
    }

    fn assistant_of(&self, call: &str) -> Option<String> {
        self.messages.iter().rev().find(|m| m.tool_calls.iter().any(|tc| tc.id == call)).map(|m| m.id.clone())
    }

    /// Clôt un appel : statut, message `tool`, évènements (l'écriture suit à l'étape suivante).
    async fn close_call(&mut self, id: &str, name: &str, status: ToolStatus, result: Value) -> Result<(), Stop> {
        let Some(tc) = self.find_call_mut(id) else { return Ok(()) };
        tc.status = status;
        let snapshot = tc.clone();
        let result = self.truncate(result);
        let mut t = Message::new(uuid(), Role::Tool, now());
        t.tool_call_id = Some(id.to_owned());
        t.tool_result = Some(result.clone());
        let tool_msg_id = t.id.clone();
        self.messages.push(t);
        if let Some(mid) = self.assistant_of(id) {
            let interactive = self.spec(name).is_some_and(|s| s.interactive);
            self.em.tool_call(&mid, &snapshot, interactive).await?;
        }
        self.em.tool_result(&tool_msg_id, id, name, &result).await?;
        self.counters.tool(matches!(status, ToolStatus::Error | ToolStatus::Rejected));
        Ok(())
    }

    /// Étiquette `<untrusted>` de l'outil qui a produit le résultat de l'appel `call_id`, s'il en a une. Un
    /// fichier lu porte son identifiant : `file:<id>` (10 §4.3).
    fn untrusted_source(&self, call_id: &str) -> Option<String> {
        let call = self.messages.iter().flat_map(|m| m.tool_calls.iter()).find(|tc| tc.id == call_id)?;
        if call.name == SPAWN_SUBAGENT {
            // Un résumé d'un texte non fiable reste non fiable (15 §2.6), quel que soit le manifeste servi.
            let result = self.messages.iter().find(|m| m.tool_call_id.as_deref() == Some(call_id));
            return Some(subagent::untrusted_label(&call.arguments, result.and_then(|m| m.tool_result.as_ref())));
        }
        let label = self.spec(&call.name)?.untrusted.as_deref()?;
        let file = (call.name == files::READ_FILE)
            .then(|| call.arguments.get("fileId").and_then(Value::as_str))
            .flatten()
            .filter(|id| runtime_protocol::ids::is_identifier(id));
        Some(file.map_or_else(|| label.to_owned(), |id| format!("{label}:{id}")))
    }

    fn spec(&self, name: &str) -> Option<&ToolSpec> {
        self.specs.iter().find(|s| s.name == name)
    }

    /// Résultat tronqué à `maxToolResultBytes` (avec mention, 09 §2).
    fn truncate(&self, result: Value) -> Value {
        let max = usize::try_from(self.init.limits.max_tool_result_bytes).unwrap_or(usize::MAX);
        let text = result.to_string();
        if text.len() <= max {
            return result;
        }
        let mut cut = max.saturating_sub(256).min(text.len());
        while cut > 0 && !text.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        json!({
            "truncated": true,
            "partial": text.get(..cut).unwrap_or_default(),
            "note": "Résultat tronqué : il dépassait la taille maximale d'un résultat d'outil.",
        })
    }

    async fn cancel(&mut self) -> Result<(), Stop> {
        if let Some(p) = self.pending.take() {
            self.awaiting_key = None;
            self.close_call(
                &p.id,
                &p.name,
                ToolStatus::Rejected,
                json!({ "error": "Action annulée par l'utilisateur." }),
            )
            .await?;
        }
        self.persist("cancelled", None).await
    }

    /// Attend du travail jusqu'à `idleShutdownSecs` (P3). `false` : inactivité ou arrêt.
    async fn wait_for_work(&mut self) -> Result<bool, Stop> {
        if self.status != "idle" && !matches!(self.status.as_str(), "failed" | "cancelled") {
            if self.messages.len() != self.saved_len || !self.consumed.is_empty() {
                self.persist("idle", self.error).await?;
            } else {
                self.post_status("idle", self.error).await?;
            }
        } else if !self.consumed.is_empty() {
            let status = self.status.clone();
            self.persist(&status, self.error).await?;
        }
        let idle = tokio::time::sleep(Duration::from_secs(self.init.limits.idle_shutdown_secs));
        tokio::pin!(idle);
        loop {
            tokio::select! {
                c = self.ctl.recv() => match c {
                    None => return Err(Stop::Pipe),
                    Some(Control::Shutdown(s)) => {
                        self.shutdown = Some(s);
                        return Ok(false);
                    }
                    Some(c) => {
                        self.on_control(c).await?;
                        if !self.queue.is_empty() {
                            return Ok(true);
                        }
                    }
                },
                () = &mut idle => return Ok(false),
            }
        }
    }

    // ------------------------------------------------------------------
    // Tour
    // ------------------------------------------------------------------

    async fn turn(&mut self) -> Result<Flow, Stop> {
        self.counters.start_turn();
        self.subagents_in_turn = 0;
        self.child_turn_tokens = 0;
        let started = Instant::now();
        let mut steps = 0u64;
        let mut turn_tokens = 0u64;
        let l = self.init.limits;
        self.set_running().await?;
        let flow = loop {
            if self.conv_tokens >= l.max_tokens_per_conversation {
                break self.fail("budget_exceeded").await?;
            }
            if started.elapsed() >= Duration::from_secs(l.max_turn_duration_secs) {
                break self.fail("turn_timeout").await?;
            }
            if steps >= l.max_steps_per_turn
                || turn_tokens.saturating_add(self.child_turn_tokens) >= l.max_tokens_per_turn
            {
                break self.end_turn(Some("step_limit")).await?;
            }
            let a = self.absorb().await?;
            if a.cancelled {
                self.cancel().await?;
                break Flow::Cancelled;
            }
            if self.shutdown.is_some() {
                self.persist("running", None).await?;
                break Flow::Shutdown;
            }
            if self.pending.is_some() {
                // Un appel attend (une décision vient de remettre une attente) : fin du tour.
                break Flow::Awaiting;
            }
            self.maybe_compact().await?;
            let deadline = after(started, Duration::from_secs(l.max_turn_duration_secs));
            steps = steps.saturating_add(1);
            let step = self.model_step(deadline).await?;
            turn_tokens = turn_tokens.saturating_add(step.tokens);
            self.conv_tokens = self.conv_tokens.saturating_add(step.tokens);
            match step.end {
                StepEnd::Error(e) => {
                    let _ = self.link.send(log("warn", "llm_error", &[("code", json!(e.code()))])).await;
                    break match e {
                        LlmError::CallBudget => self.end_turn(Some("step_limit")).await?,
                        LlmError::TokenBudget => self.fail("budget_exceeded").await?,
                        LlmError::Auth => self.fail("provider_auth").await?,
                        LlmError::NotConfigured => self.fail("provider_not_configured").await?,
                        _ => self.fail("provider_error").await?,
                    };
                }
                StepEnd::Cancelled => {
                    // Consomme la file jusqu'à l'annulation comprise (les messages d'avant restent
                    // dans l'historique) ; ce qui suit l'annulation relancera un tour.
                    let _ = self.absorb().await?;
                    self.cancel().await?;
                    break Flow::Cancelled;
                }
                StepEnd::Shutdown => {
                    self.persist("running", None).await?;
                    break Flow::Shutdown;
                }
                StepEnd::Timeout => break self.fail("turn_timeout").await?,
                StepEnd::Answer => {
                    // Messages arrivés pendant l'appel : pris en compte à l'étape suivante.
                    while let Ok(c) = self.ctl.try_recv() {
                        self.on_control(c).await?;
                    }
                    if self
                        .queue
                        .iter()
                        .any(|(_, f)| matches!(f.get("t").and_then(Value::as_str), Some("message" | "cancel")))
                    {
                        self.persist("running", None).await?;
                        continue;
                    }
                    break self.end_turn(None).await?;
                }
                StepEnd::ToolCall(idx) => match self.new_tool_call(idx).await? {
                    Flow::Continue => {}
                    other => break other,
                },
            }
        };
        self.counters.end_turn();
        self.send_metrics().await;
        Ok(flow)
    }

    async fn end_turn(&mut self, code: Option<&'static str>) -> Result<Flow, Stop> {
        if let Some(c) = code {
            self.em.error(c, None).await?;
        }
        self.persist("idle", code).await?;
        self.push("AI_TURN_DONE").await;
        Ok(Flow::Idle)
    }

    async fn fail(&mut self, code: &'static str) -> Result<Flow, Stop> {
        self.em.error(code, None).await?;
        self.persist("failed", Some(code)).await?;
        self.push("AI_FAILED").await;
        Ok(Flow::Failed)
    }

    /// Prompt système (15 §5.2) : blocs communs assemblés avec les **vraies** valeurs de la conversation (mandat du
    /// plan, outils réellement offerts). Un bloc n'est injecté que si ce qu'il décrit est offert : `steps` seulement
    /// si `update_steps` l'est, mode plan ou autonome seulement avec un mandat (jamais le plan « par défaut »).
    /// Bloc `subagents` seulement si `spawn_subagent` est offert (politique `subagents`, PC146).
    fn system_prompt(&self) -> Result<String, crate::prompt::PromptError> {
        use crate::prompt::{self, PromptInput, Regime, Role as PRole, ToolFormat};
        let mut skip: Vec<&str> = Vec::new();
        if !self.steps_offered() {
            skip.push("steps");
        }
        // Sans plan (ancien superviseur) : aucun outil `propose_actions`, donc aucun texte de mode plan.
        let mode = self.init.plan.map(|p| p.mode);
        if mode.is_none() {
            skip.push("plan_mode");
        }
        let memory = self.memory_block();
        // Blocs `resources` et `dm_excerpt` selon les vraies pièces jointes du transcript (D3).
        let (resources, dm_excerpts) = self.user_attachments().values().fold((0usize, 0usize), |(r, d), a| {
            (r.saturating_add(a.refs.saturating_sub(a.excerpts)), d.saturating_add(a.excerpts))
        });
        let assembled = prompt::assemble_without(
            &PromptInput {
                role: PRole::Parent,
                regime: Regime::Runtime,
                tool_format: ToolFormat::Native,
                mode: Some(mode.unwrap_or(pipe::PlanMode::Plan)),
                effort: self.init.llm.reasoning_effort,
                profile: None,
                // Le bloc `find_tools` n'est donné que si l'outil est réellement offert au modèle.
                has_deferred_tools: self.llm_tools.iter().any(|t| t.name == "find_tools"),
                subagents_allowed: self.subagents_offered(),
                resources,
                dm_excerpts,
                memories_injected: memory.as_ref().map_or(0, |(_, n)| *n),
                // L'outil réellement offert (le manifeste de l'API ne le sert que si la mémoire est utilisable).
                memory_offered: self.llm_tools.iter().any(|t| t.name == crate::tools::agent::memory::PROPOSE_MEMORY),
            },
            &skip,
        )?;
        // Souvenirs : bloc donné comme une donnée (enveloppe `untrusted`), à la suite du prompt (15 §4.3).
        Ok(match memory {
            Some((block, _)) => format!("{assembled}\n\n{block}"),
            None => assembled,
        })
    }

    /// Pièces jointes rendues des messages de l'utilisateur, par identifiant : rendues sur TOUT le transcript, dans
    /// l'ordre, pour que le plafond de 20 ressources compte aussi les messages déjà remplacés par un résumé de
    /// compactage (L17-steps+ctx). Un `attachments` illisible est ignoré.
    pub(crate) fn user_attachments(
        &self,
    ) -> std::collections::HashMap<String, crate::tools::search::resources::Rendered> {
        let mut refs = 0usize;
        self.messages
            .iter()
            .filter(|m| matches!(m.role, Role::User))
            .filter_map(|m| {
                crate::tools::search::resources::rendered_attachments(
                    &self.ck,
                    &self.init.session_id,
                    &m.id,
                    m.extra.get("attachments"),
                    &mut refs,
                )
                .map(|r| (m.id.clone(), r))
            })
            .collect()
    }

    /// Pièces jointes vues par l'historique pur (fiches pour le résumeur, taille pour le seuil de compactage).
    pub(crate) fn history_attachments(&self) -> history::Attachments {
        self.user_attachments()
            .into_iter()
            .map(|(id, r)| (id, history::Attached { cards: r.cards, chars: r.text.chars().count() }))
            .collect()
    }

    /// Historique au format du fournisseur : le dernier résumé de compactage remplace les tours anciens
    /// ([`crate::history`]) ; il est donné comme une donnée enveloppée, jamais comme une consigne.
    fn chat_messages(&self) -> Vec<ChatMessage> {
        let mut out = Vec::new();
        let rendered_user = self.user_attachments();
        for entry in history::context(&self.messages) {
            let (m, clipped) = match entry {
                history::Entry::Summary(text) => {
                    out.push(ChatMessage::User { content: text });
                    continue;
                }
                history::Entry::Message { m, clip } => (m, clip),
            };
            match m.role {
                Role::User => {
                    // Un message gardé est tronqué sur son texte seulement : les fiches et l'enveloppe de l'extrait, ajoutées
                    // après, ne sont jamais coupées (D5).
                    let text = m.content.as_deref().unwrap_or_default();
                    let text = if clipped { history::clip(text, 4_000) } else { text.to_owned() };
                    out.push(ChatMessage::User {
                        content: match rendered_user.get(m.id.as_str()) {
                            Some(r) if text.is_empty() => r.text.clone(),
                            Some(r) => format!("{text}\n\n{}", r.text),
                            None => text,
                        },
                    });
                }
                Role::Assistant if history::is_compaction(m) => {}
                Role::Assistant => out.push(ChatMessage::Assistant {
                    content: m.content.clone().filter(|c| !c.is_empty() || m.tool_calls.is_empty()),
                    tool_calls: m
                        .tool_calls
                        .iter()
                        .map(|tc| ChatToolCall {
                            id: tc.id.clone(),
                            name: tc.name.clone(),
                            arguments: tc.arguments.to_string(),
                        })
                        .collect(),
                }),
                Role::Tool => {
                    let content = match &m.tool_result {
                        Some(Value::String(s)) => s.clone(),
                        Some(v) => v.to_string(),
                        None => "null".to_owned(),
                    };
                    // Texte écrit par un autre que l'utilisateur : donné au modèle comme une donnée (catalogue §7.4).
                    let source = m.tool_call_id.as_deref().and_then(|id| self.untrusted_source(id));
                    out.push(ChatMessage::Tool {
                        tool_call_id: m.tool_call_id.clone().unwrap_or_default(),
                        content: source.map_or(content.clone(), |s| crate::untrusted::wrap_untrusted(&s, &content)),
                    });
                }
            }
        }
        out
    }

    async fn gateway_ticket(&mut self, force: bool) -> Result<Option<String>, Stop> {
        if self.init.llm.provider != LlmProvider::Gateway {
            return Ok(None);
        }
        if !force
            && let Some((t, at)) = &self.ticket
            && at.elapsed() < Duration::from_secs(240)
        {
            return Ok(Some(t.clone()));
        }
        let r = self.api.call(HttpMethod::Post, &format!("{PREFIX}/tickets/llm"), Some(&json!({}))).await?;
        // Q30 : l'API refuse le ticket parce que la passerelle n'est pas configurée.
        self.not_configured = matches!(r.code(), Some("gateway_not_configured" | "provider_not_configured"));
        let t = r.body.get("ticket").and_then(Value::as_str).filter(|_| r.ok()).map(str::to_owned);
        self.ticket = t.clone().map(|t| (t, Instant::now()));
        Ok(t)
    }

    /// Un appel au fournisseur (avec nouveaux essais), deltas diffusés au fil de l'eau.
    async fn model_step(&mut self, deadline: Instant) -> Result<Step, Stop> {
        let Some(socket) = self.socket.clone() else {
            return Ok(Step { tokens: 0, end: StepEnd::Error(LlmError::Transport) });
        };
        let mut attempt = 0usize;
        let mut auth_retry = false;
        loop {
            let bearer = self.gateway_ticket(auth_retry).await?;
            self.refresh_memory().await;
            if self.not_configured {
                return Ok(Step { tokens: 0, end: StepEnd::Error(LlmError::NotConfigured) });
            }
            let req = ChatRequest {
                model: self.init.llm.model.clone(),
                system: self.system_prompt().map_err(|_| Stop::Fatal("internal"))?,
                messages: self.chat_messages(),
                tools: self.llm_tools.clone(),
                reasoning_effort: self.init.llm.reasoning_effort,
                max_output_tokens: self.init.limits.max_output_tokens_per_call,
                bearer,
            };
            let t0 = Instant::now();
            let attempt_result = self.stream_once(&socket, req, deadline).await?;
            let latency = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
            match attempt_result {
                Attempt::Finished(step) => {
                    let usage = step.usage;
                    self.counters.llm_call(latency, usage.as_ref(), self.init.llm.pricing.as_ref());
                    return Ok(step.into_step());
                }
                Attempt::Interrupted(end) => return Ok(Step { tokens: 0, end }),
                Attempt::Failed { error, emitted } => {
                    self.counters.llm_call(latency, None, None);
                    if error == LlmError::Auth
                        && self.init.llm.provider == LlmProvider::Gateway
                        && !auth_retry
                        && !emitted
                    {
                        auth_retry = true;
                        continue;
                    }
                    let delay = self.opts.retry_delays.get(attempt).copied();
                    match (error.retryable() && !emitted, delay) {
                        (true, Some(d)) => {
                            attempt = attempt.saturating_add(1);
                            let d = match &error {
                                LlmError::RateLimited { retry_after_secs: Some(s) } => {
                                    Duration::from_secs((*s).min(60)).max(d)
                                }
                                _ => d,
                            };
                            let _ = self.link.send(log("info", "llm_retry", &[("code", json!(error.code()))])).await;
                            if after(Instant::now(), d) >= deadline {
                                return Ok(Step { tokens: 0, end: StepEnd::Timeout });
                            }
                            tokio::time::sleep(d).await;
                        }
                        _ => return Ok(Step { tokens: 0, end: StepEnd::Error(error) }),
                    }
                }
            }
        }
    }

    async fn stream_once(
        &mut self,
        socket: &std::path::Path,
        req: ChatRequest,
        deadline: Instant,
    ) -> Result<Attempt, Stop> {
        let (tx, mut rx) = mpsc::unbounded_channel::<LlmEvent>();
        let adapter = Arc::clone(&self.adapter);
        let socket = socket.to_path_buf();
        let task = tokio::spawn(async move {
            provider::stream_completion(&socket, adapter.as_ref(), &req, |ev| tx.send(ev).is_ok()).await
        });
        let abort = task.abort_handle();
        let message_id = uuid();
        self.live = Some(Live { id: message_id.clone(), ..Live::default() });
        let mut text = String::new();
        let mut thinking = String::new();
        let mut calls: Vec<ChatToolCall> = Vec::new();
        let mut usage: Option<Usage> = None;
        let mut finish = FinishReason::Stop;
        let mut emitted = false;
        let mut out_bytes = 0u64;
        let mut interrupted: Option<StepEnd> = None;
        let mut grace: Option<Instant> = None;
        let mut metrics = tokio::time::interval(self.opts.metrics_every);
        metrics.tick().await;
        loop {
            let limit = grace.map_or(deadline, |g| g.min(deadline));
            tokio::select! {
                ev = rx.recv() => match ev {
                    None => break,
                    Some(LlmEvent::Text(t)) => {
                        emitted = true;
                        out_bytes = out_bytes.saturating_add(u64::try_from(t.len()).unwrap_or(0));
                        self.em.text(&message_id, &t).await?;
                        text.push_str(&t);
                        if let Some(l) = &mut self.live { l.text.push_str(&t); }
                    }
                    Some(LlmEvent::Thinking(t)) => {
                        emitted = true;
                        out_bytes = out_bytes.saturating_add(u64::try_from(t.len()).unwrap_or(0));
                        self.em.thinking(&message_id, &t).await?;
                        thinking.push_str(&t);
                        if let Some(l) = &mut self.live { l.thinking.push_str(&t); }
                    }
                    Some(LlmEvent::ToolCall(c)) => calls.push(c),
                    Some(LlmEvent::Usage(u)) => {
                        // Le parent tourne toujours sur le modèle choisi par l'utilisateur, palier `main` (15 §6.4).
                        let model = self.init.llm.model.clone();
                        let origin = crate::events::UsageOrigin { model: Some(&model), tier: Some("main"), child_id: None };
                        self.em.usage_of(&message_id, &u, &origin).await?;
                        usage = Some(u);
                    }
                    Some(LlmEvent::Done(r)) => finish = r,
                },
                c = self.ctl.recv() => match c {
                    None => {
                        abort.abort();
                        return Err(Stop::Pipe);
                    }
                    Some(Control::Inbox(items)) => {
                        self.enqueue_ws(items);
                        if self.queue.iter().any(|(_, f)| f.get("t").and_then(Value::as_str) == Some("cancel")) {
                            abort.abort();
                            interrupted = Some(StepEnd::Cancelled);
                            break;
                        }
                    }
                    Some(Control::Shutdown(s)) => {
                        self.shutdown = Some(s);
                        if s.grace_ms == 0 {
                            abort.abort();
                            interrupted = Some(StepEnd::Shutdown);
                            break;
                        }
                        grace = Some(after(Instant::now(), Duration::from_millis(s.grace_ms)));
                    }
                    Some(Control::Snapshot(id)) => self.snapshot(&id).await?,
                    Some(Control::Child(_)) => {}
                },
                _ = metrics.tick() => {
                    let _ = self.link.send(WorkerMsg::Metrics(Box::new(self.counters.m))).await;
                }
                () = tokio::time::sleep_until(limit.into()) => {
                    abort.abort();
                    interrupted = Some(if grace.is_some() { StepEnd::Shutdown } else { StepEnd::Timeout });
                    break;
                }
            }
        }
        self.live = None;
        if let Some(end) = interrupted {
            if end == StepEnd::Cancelled && (!text.is_empty() || !thinking.is_empty()) {
                // Texte déjà vu par l'utilisateur : gardé.
                let mut m = Message::new(message_id, Role::Assistant, now());
                m.content = Some(text);
                m.thinking = (!thinking.is_empty()).then_some(thinking);
                self.messages.push(m);
            }
            return Ok(Attempt::Interrupted(end));
        }
        let result = match task.await {
            Ok(r) => r,
            Err(_) => Err(LlmError::Transport),
        };
        if let Err(error) = result {
            return Ok(Attempt::Failed { error, emitted });
        }
        let tokens =
            usage.map_or_else(|| out_bytes.saturating_add(estimate_request(&self.messages)) / 4, |u| u.total());
        let mut m = Message::new(message_id, Role::Assistant, now());
        m.thinking = (!thinking.is_empty()).then_some(thinking);
        m.usage = usage.map(usage_json);
        let call = calls.into_iter().next().filter(|_| finish == FinishReason::ToolCalls);
        let has_call = call.is_some();
        m.content = if has_call && text.is_empty() { None } else { Some(text) };
        if let Some(c) = call {
            // Identifiant toujours tiré par le worker (jamais celui du fournisseur, qui entre dans les
            // AAD, les ids de boîte et les journaux) : l'historique renvoyé au fournisseur porte le
            // même identifiant dans l'appel et dans son résultat.
            let id = call_id();
            // Arguments illisibles (JSON tronqué par `finish_reason: length`, non objet) : l'appel
            // n'est jamais exécuté, le modèle reçoit une erreur.
            let parsed = serde_json::from_str::<Value>(&c.arguments).ok().filter(Value::is_object);
            let spec = self.spec(&c.name).cloned();
            let is_send_file = c.name == crate::artifact::SEND_FILE;
            m.tool_calls.push(ToolCall {
                id,
                name: c.name,
                status: if parsed.is_some() { ToolStatus::Pending } else { ToolStatus::Error },
                arguments: parsed.unwrap_or_else(|| json!({})),
                // `send_file` : propre au worker, `client` non mutant (13 §2.1).
                category: if is_send_file {
                    "client".to_owned()
                } else {
                    spec.as_ref().map_or_else(|| "server".to_owned(), |s| s.category.clone())
                },
                mutating: !is_send_file && spec.as_ref().is_none_or(|s| s.mutating),
            });
        }
        self.messages.push(m);
        let idx = self.messages.len().saturating_sub(1);
        Ok(Attempt::Finished(Finished { usage, tokens, tool_call: has_call.then_some(idx) }))
    }

    // ------------------------------------------------------------------
    // Outils
    // ------------------------------------------------------------------

    /// Appel d'outil tout juste produit par le modèle (dans `messages[idx]`).
    async fn new_tool_call(&mut self, idx: usize) -> Result<Flow, Stop> {
        let Some(tc) = self.messages.get(idx).and_then(|m| m.tool_calls.first()).cloned() else {
            return Ok(Flow::Continue);
        };
        if tc.status == ToolStatus::Error {
            self.close_call(&tc.id, &tc.name, ToolStatus::Error, json!({ "error": "invalid_tool_arguments" })).await?;
            self.persist("running", None).await?;
            return Ok(Flow::Continue);
        }
        if tc.name == crate::plan::PROPOSE_ACTIONS && self.init.plan.is_some() {
            return self.propose_actions(idx, tc).await;
        }
        if tc.name == crate::artifact::SEND_FILE {
            return self.send_file(idx, tc).await;
        }
        // `spawn_subagent` (15 §2.2) : `auto` interne, hors plan et hors `toolPolicy`, s'il est au manifeste.
        if tc.name == SPAWN_SUBAGENT && self.subagents_offered() {
            return self.spawn_subagent(idx, tc).await;
        }
        let spec = self.spec(&tc.name).cloned();
        match tools::decide(spec.as_ref(), &self.init.tool_policy) {
            Decision::Unknown => {
                self.close_call(
                    &tc.id,
                    &tc.name,
                    ToolStatus::Error,
                    json!({ "error": format!("Outil inconnu: {}", tc.name) }),
                )
                .await?;
                self.persist("running", None).await?;
                Ok(Flow::Continue)
            }
            Decision::Deny => {
                self.close_call(&tc.id, &tc.name, ToolStatus::Rejected, json!({ "error": "tool_denied_by_policy" }))
                    .await?;
                self.persist("running", None).await?;
                Ok(Flow::Continue)
            }
            // Outil que le modèle ne voit pas (masqué par le plan : `ask` mutant, appareil) mais qu'il
            // appelle quand même : jamais l'ancienne confirmation outil par outil, retour à `propose_actions`.
            Decision::AskConfirmation | Decision::Auto | Decision::Unavailable
                if self.init.plan.is_some() && !self.llm_tools.iter().any(|t| t.name == tc.name) =>
            {
                self.close_call(
                    &tc.id,
                    &tc.name,
                    ToolStatus::Error,
                    json!({
                        "error": "use_propose_actions",
                        "message": "Cet outil ne s'appelle pas directement : propose-le dans un plan avec `propose_actions`.",
                    }),
                )
                .await?;
                self.persist("running", None).await?;
                Ok(Flow::Continue)
            }
            // Outil que le worker n'exécute pas (appareil seulement) : refus immédiat, pas de confirmation (m10).
            Decision::Unavailable => {
                let body = if tc.name == synco_e2ee::plan::config::CONFIG_TOOL {
                    match tools::org_config::refusal() {
                        tools::Outcome::Failed(v) => v,
                        _ => json!({ "error": "tool_unavailable_in_runtime" }),
                    }
                } else {
                    json!({ "error": "tool_unavailable_in_runtime", "tool": tc.name })
                };
                self.close_call(&tc.id, &tc.name, ToolStatus::Error, body).await?;
                self.persist("running", None).await?;
                Ok(Flow::Continue)
            }
            Decision::AwaitUser | Decision::AskConfirmation => {
                let Some(spec) = spec else { return Ok(Flow::Continue) };
                let (status, push) = if spec.interactive {
                    ("awaiting_user", "AI_AWAITING_USER")
                } else {
                    ("awaiting_confirmation", "AI_AWAITING_CONFIRMATION")
                };
                self.pending = Some(PendingToolCall {
                    id: tc.id.clone(),
                    name: tc.name.clone(),
                    args: tc.arguments.clone(),
                    category: spec.category.clone(),
                    mutating: spec.mutating,
                    interactive: spec.interactive,
                    plan_id: None,
                    guard: None,
                    nonce: crate::transcript::new_nonce(),
                    accepted: false,
                });
                let mid = self.messages.get(idx).map(|m| m.id.clone()).unwrap_or_default();
                self.em.tool_call(&mid, &tc, spec.interactive).await?;
                self.persist(status, None).await?;
                self.push(push).await;
                Ok(Flow::Awaiting)
            }
            Decision::Auto if web::is_web_tool(&tc.name) => match spec {
                Some(spec) => self.web_gate(idx, tc, spec).await,
                None => Ok(Flow::Continue),
            },
            Decision::Auto => self.execute_existing(&tc.id).await,
        }
    }

    /// Exécute un appel déjà présent dans l'historique (accepté, automatique, ou repris).
    async fn execute_existing(&mut self, id: &str) -> Result<Flow, Stop> {
        let Some(tc) = self.find_call_mut(id).map(|t| t.clone()) else { return Ok(Flow::Continue) };
        // Jamais relancé ni exécuté hors de [`Self::spawn_subagent`] (G6).
        if tc.name == SPAWN_SUBAGENT {
            let result = json!({ "error": "unknown_outcome", "note": UNKNOWN_OUTCOME_NOTE });
            self.close_call(&tc.id, &tc.name, ToolStatus::Error, result).await?;
            self.persist("running", None).await?;
            return Ok(Flow::Continue);
        }
        let Some(spec) = self.spec(&tc.name).cloned() else {
            self.close_call(
                &tc.id,
                &tc.name,
                ToolStatus::Error,
                json!({ "error": format!("Outil inconnu: {}", tc.name) }),
            )
            .await?;
            self.persist("running", None).await?;
            return Ok(Flow::Continue);
        };
        if self.init.tool_policy.get(&tc.name) == Some(&pipe::ToolPolicy::Deny) {
            self.close_call(&tc.id, &tc.name, ToolStatus::Rejected, json!({ "error": "tool_denied_by_policy" }))
                .await?;
            self.persist("running", None).await?;
            return Ok(Flow::Continue);
        }
        let mid = self.assistant_of(&tc.id).unwrap_or_default();
        if let Some(t) = self.find_call_mut(&tc.id) {
            t.status = ToolStatus::Executing;
        }
        let executing = ToolCall { status: ToolStatus::Executing, ..tc.clone() };
        if spec.mutating {
            // Écriture anticipée (08 §5) : l'outil ne s'exécute qu'une fois l'écriture confirmée.
            self.persist("running", None).await?;
        }
        self.em.tool_call(&mid, &executing, spec.interactive).await?;
        let mut outcome = self.run_tool(&spec, &tc.arguments).await;
        if web::is_web_tool(&tc.name)
            && matches!(&outcome, Outcome::Failed(v) if v.get("error").and_then(Value::as_str) == Some(web::UNAVAILABLE))
        {
            self.close_web();
        }
        if let Outcome::NeedKey { kind, reference, min_version } = &outcome {
            self.link
                .send(WorkerMsg::NeedKey(NeedKeyMsg {
                    kind: (*kind).to_owned(),
                    reference: reference.clone(),
                    version: None,
                }))
                .await?;
            if self.wait_key(kind, reference, *min_version).await {
                outcome = self.run_tool(&spec, &tc.arguments).await;
            }
        }
        match outcome {
            Outcome::LeaseLost => Err(Stop::LeaseLost),
            Outcome::NeedKey { kind, reference, min_version } => {
                // Clé indispensable à une ressource désignée explicitement (03 §11) : `awaiting_key`,
                // reprise automatique quand la synchro P11 l'apporte (l'appel reste `accepted`).
                if let Some(t) = self.find_call_mut(&tc.id) {
                    t.status = ToolStatus::Accepted;
                }
                self.pending = Some(PendingToolCall {
                    id: tc.id.clone(),
                    name: tc.name.clone(),
                    args: tc.arguments.clone(),
                    category: spec.category.clone(),
                    mutating: spec.mutating,
                    interactive: spec.interactive,
                    plan_id: None,
                    guard: None,
                    nonce: crate::transcript::new_nonce(),
                    accepted: true,
                });
                self.awaiting_key = Some(awaiting_key_value(kind, &reference, min_version));
                let accepted = ToolCall { status: ToolStatus::Accepted, ..tc };
                self.em.tool_call(&mid, &accepted, spec.interactive).await?;
                self.em.error("key_unavailable", None).await?;
                self.persist("awaiting_key", None).await?;
                self.push("AI_AWAITING_KEY").await;
                Ok(Flow::Awaiting)
            }
            Outcome::Done(v) => {
                self.close_call(&tc.id, &tc.name, ToolStatus::Done, v).await?;
                if tc.name == UPDATE_STEPS {
                    self.emit_steps(&mid, &tc).await?;
                }
                self.persist("running", None).await?;
                Ok(Flow::Continue)
            }
            Outcome::Failed(v) => {
                if v.get("error").and_then(Value::as_str) == Some("unknown_outcome") {
                    self.events.push(unknown_event(&tc.name));
                }
                self.close_call(&tc.id, &tc.name, ToolStatus::Error, v).await?;
                self.persist("running", None).await?;
                Ok(Flow::Continue)
            }
        }
    }

    async fn run_tool(&self, spec: &ToolSpec, args: &Value) -> Outcome {
        if web::is_web_tool(&spec.name) {
            // `web_fetch` désactivé par la configuration du runtime : jamais d'appel, même accepté.
            let fetch_off = spec.name == web::WEB_FETCH && !self.init.web.as_ref().is_some_and(|w| w.fetch);
            let socket = self.web_socket.as_deref().filter(|_| !fetch_off);
            return web::execute(socket, &spec.name, args).await;
        }
        let ctx = ToolCtx {
            api: &self.api,
            lease_epoch: self.init.lease_epoch,
            user_id: &self.init.user_id,
            plan: None,
            cdn_socket: self.cdn_socket.as_deref(),
        };
        // `update_steps` : validation locale, aucun aller-retour vers l'API (le texte des étapes n'y va pas).
        if spec.name == UPDATE_STEPS
            && let Some(o) = tools::agent::run(&ctx, &spec.name, args).await
        {
            return o;
        }
        tools::execute(&ctx, spec, args).await
    }

    async fn wait_key(&self, kind: &str, reference: &str, min_version: Option<u32>) -> bool {
        let deadline = after(Instant::now(), self.opts.need_key_wait);
        loop {
            let present = self.link.with_keys(|k| match kind {
                "space" => k.space(reference).is_some_and(|(v, _)| v >= min_version.unwrap_or(0)),
                _ => k.thread_latest(reference).is_some_and(|(v, _)| v >= min_version.unwrap_or(0)),
            });
            if present {
                return true;
            }
            if Instant::now() >= deadline || self.link.is_closed() {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

/// Valeur de `awaitingKey` : `<kind>:<ref>`, plus `@<minVersion>` quand la clé détenue est plus ancienne
/// que celle de la ressource (14 §7) ; l'API réveille la conversation quand une entrée de version ≥
/// `minVersion` arrive dans la délégation.
fn awaiting_key_value(kind: &str, reference: &str, min_version: Option<u32>) -> String {
    match min_version {
        Some(v) => format!("{kind}:{reference}@{v}"),
        None => format!("{kind}:{reference}"),
    }
}

/// Suite du renouvellement du bail après une réponse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Renewal {
    /// Renouvelé, ou échec passager (délai, relais, 5xx) : réessayer au prochain intervalle.
    Continue,
    /// Bail repris par un autre : plus aucune écriture.
    Lost,
    /// Pipe fermé : le worker s'arrête de toute façon.
    PipeClosed,
}

fn renewal_step(r: &Result<ApiResponse, link::LinkError>) -> Renewal {
    match r {
        Ok(r) if r.code() == Some("lease_conflict") => Renewal::Lost,
        Err(link::LinkError::Closed) => Renewal::PipeClosed,
        Ok(_) | Err(link::LinkError::Timeout) => Renewal::Continue,
    }
}

/// Évènement de journal `tool_unknown_outcome` (`code` = nom de l'outil, 04 §4.2).
fn unknown_event(name: &str) -> Value {
    let code: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    if code.is_empty() {
        json!({ "type": "tool_unknown_outcome" })
    } else {
        json!({ "type": "tool_unknown_outcome", "code": code })
    }
}

/// Fin d'une étape (appel au modèle).
#[derive(Debug, Clone, PartialEq, Eq)]
enum StepEnd {
    /// Réponse sans outil.
    Answer,
    /// Appel d'outil dans `messages[idx]`.
    ToolCall(usize),
    /// Échec du fournisseur.
    Error(LlmError),
    /// Annulation reçue pendant l'appel.
    Cancelled,
    /// Arrêt demandé pendant l'appel.
    Shutdown,
    /// Durée du tour dépassée pendant l'appel.
    Timeout,
}

struct Step {
    tokens: u64,
    end: StepEnd,
}

struct Finished {
    usage: Option<Usage>,
    tokens: u64,
    tool_call: Option<usize>,
}

impl Finished {
    fn into_step(self) -> Step {
        Step { tokens: self.tokens, end: self.tool_call.map_or(StepEnd::Answer, StepEnd::ToolCall) }
    }
}

enum Attempt {
    Finished(Finished),
    Interrupted(StepEnd),
    Failed { error: LlmError, emitted: bool },
}

fn estimate_request(messages: &[Message]) -> u64 {
    messages
        .iter()
        .map(|m| {
            let calls: usize = m.tool_calls.iter().map(|t| t.arguments.to_string().len()).sum();
            m.content
                .as_ref()
                .map_or(0, String::len)
                .saturating_add(m.tool_result.as_ref().map_or(0, |r| r.to_string().len()))
                .saturating_add(calls)
        })
        .fold(0u64, |acc, n| acc.saturating_add(u64::try_from(n).unwrap_or(0)))
}

/// `t + d`, borné (un délai démesuré revient à « jamais »).
fn after(t: Instant, d: Duration) -> Instant {
    t.checked_add(d).or_else(|| t.checked_add(Duration::from_secs(86_400 * 365))).unwrap_or(t)
}

fn usage_json(u: Usage) -> Value {
    let mut v = json!({});
    for (k, x) in [
        ("promptTokens", u.prompt_tokens),
        ("completionTokens", u.completion_tokens),
        ("totalTokens", u.total_tokens),
        ("reasoningTokens", u.reasoning_tokens),
    ] {
        if let Some(x) = x {
            crate::json_set(&mut v, k, json!(x));
        }
    }
    if v.get("totalTokens").is_none() {
        crate::json_set(&mut v, "totalTokens", json!(u.total()));
    }
    v
}

/// Identifiant d'élément de boîte bien formé (05 §6.2) : `<id>` ou `confirm|answer|upload|cancel:<id>`,
/// `<id>` conforme à 00 §3.2. Il ne contient alors que `[A-Za-z0-9_:-]`, sûrs tels quels dans la
/// requête `?after=` : un encodage pourcent n'y changerait rien, et le relais du superviseur refuse
/// `%` dans un chemin (`worker_path_allowed`).
fn valid_inbox_id(id: &str) -> bool {
    match id.split_once(':') {
        None => runtime_protocol::ids::is_identifier(id),
        // `plan:<planId>:<k>` (résultat de phase d'appareil, 12 §9).
        Some(("plan", rest)) => rest.split_once(':').is_some_and(|(plan_id, k)| {
            runtime_protocol::ids::is_identifier(plan_id) && !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit())
        }),
        Some((kind, rest)) => {
            matches!(kind, "confirm" | "answer" | "upload" | "cancel" | "decision" | "stop")
                && runtime_protocol::ids::is_identifier(rest)
        }
    }
}

/// Identifiant d'un élément de boîte arrivé par WebSocket (05 §6.2).
fn inbox_id(frame: &Value) -> Option<String> {
    let t = frame.get("t")?.as_str()?;
    let id = match t {
        "message" => frame.get("id")?.as_str()?.to_owned(),
        "cancel" => format!("cancel:{}", frame.get("id")?.as_str()?),
        "confirm" | "answer" | "upload" => format!("{t}:{}", frame.get("toolCallId")?.as_str()?),
        "plan_result" => format!("plan:{}:{}", frame.get("planId")?.as_str()?, frame.get("phase")?.as_u64()?),
        _ => return None,
    };
    Some(id)
}

/// Message en clair pour `snapshot` (protégé par le chiffrement de `state`, 05 §5.2).
fn clear_message(m: &Message) -> Value {
    let mut v = json!({ "id": m.id, "role": m.role.as_str(), "content": m.content, "createdAt": m.created_at });
    if let Some(t) = &m.thinking {
        crate::json_set(&mut v, "thinking", json!(t));
    }
    if !m.tool_calls.is_empty() {
        crate::json_set(&mut v, "toolCalls", Value::Array(
            m.tool_calls
                .iter()
                .map(|tc| json!({ "id": tc.id, "name": tc.name, "arguments": tc.arguments, "category": tc.category, "mutating": tc.mutating, "status": tc.status.as_str() }))
                .collect(),
        ));
    }
    if let Some(id) = &m.tool_call_id {
        crate::json_set(&mut v, "toolCallId", json!(id));
    }
    if let Some(r) = &m.tool_result {
        crate::json_set(&mut v, "toolResult", r.clone());
    }
    if let Some(u) = &m.usage {
        crate::json_set(&mut v, "usage", u.clone());
    }
    v
}

fn clear_pending(p: &PendingToolCall) -> Value {
    let mut v = json!({ "id": p.id, "name": p.name, "args": p.args, "category": p.category, "mutating": p.mutating, "interactive": p.interactive });
    if let Some(plan_id) = &p.plan_id {
        crate::json_set(&mut v, "planId", json!(plan_id));
    }
    // Motifs de la garde web (10 §4.4) et aléa de l'attente (L20 SR1), en clair : le snapshot entier est chiffré
    // sous `CK` (05 §5), le serveur ne peut ni les lire ni les retirer.
    if let Some(guard) = &p.guard {
        crate::json_set(&mut v, "guard", json!(guard));
    }
    if p.plan_id.is_none() {
        crate::json_set(&mut v, "nonce", json!(p.nonce));
    }
    v
}

/// Pour les tests : identifiants des éléments de boîte.
#[doc(hidden)]
#[must_use]
pub fn inbox_item_id(frame: &Value) -> Option<String> {
    inbox_id(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: Value, relay: Option<&str>) -> ApiResponse {
        ApiResponse { status, body, relay_error: relay.map(str::to_owned), retry_after: None }
    }

    #[test]
    fn snapshot_porte_la_garde_web() {
        let p = PendingToolCall {
            id: "call_1".into(),
            name: "web_search".into(),
            args: json!({ "query": "x" }),
            category: "client".into(),
            mutating: false,
            interactive: false,
            plan_id: None,
            guard: Some(web::guard_plaintext(&["member_name"], &[(0, 4)])),
            nonce: crate::transcript::new_nonce(),
            accepted: false,
        };
        let v = clear_pending(&p);
        let g: Value = serde_json::from_str(v["guard"].as_str().expect("guard")).expect("json");
        assert_eq!(g, json!({ "v": 1, "reasons": ["member_name"], "spans": [{ "start": 0, "end": 4 }] }));
        assert_eq!(v["nonce"], p.nonce.as_str(), "aléa de l'attente dans le snapshot (chiffré)");
        assert!(clear_pending(&PendingToolCall { guard: None, ..p }).get("guard").is_none());
    }

    #[test]
    fn identifiants_de_boite() {
        for ok in [
            "3c2b1a09-8f7e-4d6c-9b5a-493827161504",
            "confirm:call_1",
            "cancel:abc",
            "upload:x",
            "decision:3c2b1a09-8f7e-4d6c-9b5a-493827161504",
            "stop:3c2b1a09-8f7e-4d6c-9b5a-493827161504",
            "plan:3c2b1a09-8f7e-4d6c-9b5a-493827161504:12",
        ] {
            assert!(valid_inbox_id(ok), "{ok}");
        }
        for bad in [
            "plan:x",
            "plan:x:",
            "plan:x:1a",
            "plan:a&b:1",
            "plan:x:1:2",
            "decision:",
            "decision:a:b",
            "a&b:x",
            "confirm:a&b",
            "x?y",
            "autre:x",
            "confirm:",
            "a b",
            "confirm:x:y",
            "",
        ] {
            assert!(!valid_inbox_id(bad), "{bad}");
        }
    }

    #[test]
    fn renouvellement_du_bail() {
        // M1 : un délai ne coupe pas le renouvellement pour le reste de la vie du worker.
        assert_eq!(renewal_step(&Err(link::LinkError::Timeout)), Renewal::Continue);
        assert_eq!(renewal_step(&Ok(resp(0, Value::Null, Some("relay_network")))), Renewal::Continue);
        assert_eq!(renewal_step(&Ok(resp(503, json!({ "error": "internal" }), None))), Renewal::Continue);
        assert_eq!(renewal_step(&Ok(resp(200, json!({ "leaseEpoch": 1 }), None))), Renewal::Continue);
        assert_eq!(renewal_step(&Ok(resp(409, json!({ "error": "lease_conflict" }), None))), Renewal::Lost);
        assert_eq!(renewal_step(&Err(link::LinkError::Closed)), Renewal::PipeClosed);
    }
}
