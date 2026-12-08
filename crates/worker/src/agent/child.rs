//! Worker **enfant** (sous-agent, docs/plan/15 §2, 06 §3.4, §4.4 ; L17-sub-rt-2) : une boucle d'agent courte, sans
//! conversation à elle. Le superviseur a déjà choisi ses clés (`refs` ∩ délégation, jamais `CK`), ses outils, son
//! modèle et ses plafonds ; ce module ajoute une défense en profondeur et respecte le contrat du pipe :
//!
//! - **outils** : seulement ceux dont la politique effective est `auto` (jamais `ask`, `deny`, sensible, interactif,
//!   d'appareil ni exclu par 15 §2.4 règle 1), même si le modèle en appelle un autre ou si le superviseur en
//!   laissait passer un (`tool_not_allowed_for_subagent`, rien n'est envoyé) ;
//! - **routes** : liste fermée appliquée **avant** l'envoi ([`crate::api::ChildScope`]) ; une ressource hors des
//!   `refs` rend `key_not_delegated` au modèle au lieu d'une requête qui ferait tuer l'enfant ;
//! - **exécution** : corps exactement `{ leaseEpoch, args }`, une seule partie, identifiant de la `signed_request`
//!   = identifiant de l'appel d'outil (repris comme `toolCallId` dans l'en-tête du superviseur) ; 10 outils `auto`
//!   mutants au plus (`child_action_limit`) ;
//! - **sorties** : jamais `event`, `status`, `need_key`, `inbox_ack`, `snapshot`, `sign_message`, trame `0x02` ni
//!   `child_spawn` ; des `child_output delta`, puis **un seul** `child_output final` ;
//! - **propositions** (mode plan, profil `synco`) : `propose_actions` reste local, validé avec le validateur du plan
//!   et joint au résultat (`proposals`, 20 actions au plus) ; rien n'est déposé, le parent revalide.
//!
//! Rien n'est écrit : pas d'historique, pas de bail, pas de journal de contenu.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use runtime_protocol::pipe::{
    self, ChildInit, ChildOutputKind, ChildOutputMsg, ChildProfile, DoneMsg, DoneReason, HttpMethod, LlmProvider,
    ToolPolicy, WorkerMsg,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::{AgentOptions, after, call_id, log, uuid};
use crate::api::{Api, ChildScope, KEY_NOT_DELEGATED, PREFIX};
use crate::link::{Control, Link};
use crate::metrics::Counters;
use crate::provider::{
    self, ChatMessage, ChatRequest, ChatToolCall, FinishReason, LlmAdapter, LlmError, LlmEvent, ToolDef,
};
use crate::tools::{self, Decision, Outcome, ToolCtx, ToolSpec, files, web};

/// Outils jamais exécutés par un enfant (15 §2.4 règle 1), même s'ils lui étaient servis.
pub const CHILD_EXCLUDED: [&str; 11] = [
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
/// Refus d'un outil que l'enfant n'a pas reçu (ou dont la politique n'est pas `auto`).
pub const TOOL_NOT_ALLOWED: &str = "tool_not_allowed_for_subagent";
/// Au-delà de 10 outils `auto` mutants.
pub const ACTION_LIMIT: &str = "child_action_limit";
/// Actions proposées au plus (15 §2.4 règle 6).
pub const MAX_PROPOSALS: usize = 20;
/// Texte d'un `delta` envoyé au plus (le superviseur borne à 8 Kio).
const DELTA_BYTES: usize = 2 * 1024;
/// Note du résultat quand les étapes sont épuisées avant une réponse.
const STEPS_NOTE: &str = "[Limite d'étapes du sous-agent atteinte avant la fin de la sous-tâche.]";

/// Fin d'un appel au modèle.
enum StepOut {
    /// Réponse sans outil : texte final.
    Answer(String),
    /// Appel d'outil (le premier), avec le texte qui le précède.
    Tool(String, ChatToolCall),
    /// Erreur du fournisseur ou délai.
    Failed,
    /// Arrêt demandé ou pipe fermé.
    Stopped,
}

/// Sous-agent en cours.
struct Child {
    link: Link,
    api: Api,
    init: pipe::Init,
    child: ChildInit,
    ctl: mpsc::Receiver<Control>,
    socket: Option<PathBuf>,
    adapter: Arc<dyn LlmAdapter>,
    opts: AgentOptions,
    /// Outils exécutables par l'enfant (politique effective `auto`).
    tools: BTreeMap<String, ToolSpec>,
    llm_tools: Vec<ToolDef>,
    history: Vec<ChatMessage>,
    proposals: Option<Value>,
    /// Outils `auto` mutants exécutés.
    actions: u64,
    counters: Counters,
    web_socket: Option<PathBuf>,
    cdn_socket: Option<PathBuf>,
    final_sent: bool,
    started: Instant,
}

/// Point d'entrée d'un worker `role: "child"` (après la poignée de main). Rend la raison de fin, après `done`.
pub(super) async fn run(
    link: Link,
    init: pipe::Init,
    ctl: mpsc::Receiver<Control>,
    socket: Option<PathBuf>,
    opts: AgentOptions,
) -> DoneReason {
    let Some(child) = init.child.clone() else {
        let _ = link.send(log("error", "child_init_missing", &[])).await;
        let _ = link.send(WorkerMsg::Done(DoneMsg { reason: DoneReason::Failed })).await;
        return DoneReason::Failed;
    };
    let mut c = Child::new(link, init, child, ctl, socket, opts);
    let reason = c.main().await;
    c.link.with_keys(crate::keys::KeyStore::clear);
    let _ = c.link.send(WorkerMsg::Metrics(Box::new(c.counters.m))).await;
    let _ = c.link.send(WorkerMsg::Done(DoneMsg { reason })).await;
    reason
}

/// Périmètre de l'enfant d'après son `init` (`refs`, profil, relais), copie de la liste fermée du superviseur.
#[must_use]
pub fn scope_of(init: &pipe::Init, child: &ChildInit, tools: BTreeSet<String>) -> ChildScope {
    let mut threads = HashSet::new();
    let mut spaces = HashSet::new();
    for r in &child.refs {
        match r.split_once(':') {
            Some(("thread", id)) => {
                threads.insert(id.to_owned());
            }
            Some(("space", id)) => {
                spaces.insert(id.to_owned());
            }
            _ => {}
        }
    }
    let synco = child.profile == ChildProfile::Synco;
    ChildScope {
        session_id: init.session_id.clone(),
        synco,
        threads,
        spaces,
        cdn: synco && init.cdn_relay,
        gateway: init.llm.provider == LlmProvider::Gateway,
        tools,
    }
}

/// Outils qu'un enfant exécute (hypothèse 1 de la relecture L17-sub-rt-1, défense en profondeur) : présents au
/// manifeste servi, **`auto` dans la politique remise par le superviseur** et de politique effective `auto`
/// ([`tools::decide`] : ni `ask`, ni `deny`, ni sensible, ni interactif, ni d'appareil), jamais un outil exclu ;
/// web seulement pour le profil `web` avec le socket monté ; `read_file` seulement avec le relais `cdn`.
#[must_use]
pub fn allowed_tools(
    specs: &[ToolSpec],
    policy: &BTreeMap<String, ToolPolicy>,
    profile: ChildProfile,
    web_available: bool,
    web_fetch: bool,
    cdn: bool,
) -> BTreeMap<String, ToolSpec> {
    specs
        .iter()
        .filter(|s| {
            let name = s.name.as_str();
            let profile_ok = match profile {
                ChildProfile::Analyst => false,
                ChildProfile::Web => match name {
                    web::WEB_SEARCH => web_available,
                    web::WEB_FETCH => web_available && web_fetch,
                    _ => false,
                },
                ChildProfile::Synco => !web::is_web_tool(name) && (name != files::READ_FILE || cdn),
            };
            profile_ok
                && !CHILD_EXCLUDED.contains(&name)
                && !s.may_mutate
                && policy.get(name) == Some(&ToolPolicy::Auto)
                && tools::effective_policy(s, policy) == ToolPolicy::Auto
                && !(s.sensitive && !s.sensitive_auto_allowed)
                && tools::decide(Some(s), policy) == Decision::Auto
        })
        .map(|s| (s.name.clone(), s.clone()))
        .collect()
}

/// Brouillon de `propose_actions` d'un enfant (15 §2.4 règle 6) : validé avec le validateur du plan (12 §5), sans
/// rien déposer. L'enfant n'a pas le manifeste du parent : un `server.call` vers un outil qu'il n'a pas reçu est
/// validé contre un schéma ouvert, et le **parent** revalide tout avec son manifeste. 20 actions au plus.
///
/// # Errors
/// Le `detail` de `plan_invalid`.
pub fn validate_proposals(
    args: &Value,
    cfg: &pipe::PlanInit,
    session_id: &str,
    specs: &BTreeMap<String, ToolSpec>,
    delegated_threads: BTreeSet<String>,
) -> Result<Value, &'static str> {
    let actions = args.get("actions").and_then(Value::as_array).ok_or("plan_actions")?;
    if actions.is_empty() || actions.len() > MAX_PROPOSALS {
        return Err("proposals_limit");
    }
    let mut all: Vec<ToolSpec> = specs.values().cloned().collect();
    // Schéma ouvert d'un outil que l'enfant n'a pas : les champs donnés (types admis par le plan) et ceux d'`argsRefs`.
    let mut open: BTreeMap<String, serde_json::Map<String, Value>> = BTreeMap::new();
    for a in actions {
        if a.get("kind").and_then(Value::as_str) == Some("server.call")
            && let Some(tool) = a.get("tool").and_then(Value::as_str)
            && runtime_protocol::ids::is_identifier(tool)
            && !specs.contains_key(tool)
        {
            let props = open.entry(tool.to_owned()).or_default();
            for (k, v) in a.get("args").and_then(Value::as_object).into_iter().flatten() {
                let t = match v {
                    Value::String(_) => "string",
                    Value::Bool(_) => "boolean",
                    Value::Number(n) if n.is_u64() || n.is_i64() => "integer",
                    _ => continue,
                };
                props.entry(k.clone()).or_insert_with(|| json!({ "type": t }));
            }
            for k in a.get("argsRefs").and_then(Value::as_object).into_iter().flatten().map(|(k, _)| k) {
                props.entry(k.clone()).or_insert_with(|| json!({ "type": "string" }));
            }
        }
    }
    for (tool, props) in open {
        all.push(ToolSpec {
            name: tool,
            description: String::new(),
            category: "server".to_owned(),
            mutating: true,
            interactive: false,
            parameters: json!({ "type": "object", "properties": props }),
            domain: None,
            risk: None,
            sensitive: false,
            default_policy: None,
            sensitive_auto_allowed: false,
            untrusted: None,
            runtime: None,
            may_mutate: false,
        });
    }
    let facts = synco_e2ee::plan::ExecutorFacts {
        delegated_threads,
        runtime_authored_messages: BTreeSet::new(),
        available_tools: all.iter().map(|s| s.name.clone()).collect(),
    };
    let plan_id = uuid();
    crate::plan::propose(args, (&plan_id, session_id, "call_child"), unix_secs(), cfg, &all, &BTreeMap::new(), &facts)?;
    Ok(args.clone())
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Child {
    fn new(
        link: Link,
        init: pipe::Init,
        child: ChildInit,
        ctl: mpsc::Receiver<Control>,
        socket: Option<PathBuf>,
        opts: AgentOptions,
    ) -> Self {
        let adapter: Arc<dyn LlmAdapter> = Arc::from(provider::adapter_for(init.llm.provider));
        let web_socket = init
            .web
            .as_ref()
            .filter(|w| w.available && child.profile == ChildProfile::Web)
            .and(socket.as_ref())
            .map(|s| s.with_file_name(web::WEB_SOCKET_NAME));
        let cdn_socket = (init.cdn_relay && child.profile == ChildProfile::Synco)
            .then_some(())
            .and(socket.as_ref())
            .map(|s| s.with_file_name(files::CDN_SOCKET_NAME));
        // Avant le manifeste : aucune exécution permise (seul `GET …/tools` passe).
        let api = Api::new(link.clone(), &init.session_id).with_child_scope(scope_of(&init, &child, BTreeSet::new()));
        Self {
            link,
            api,
            init,
            child,
            ctl,
            socket,
            adapter,
            opts,
            tools: BTreeMap::new(),
            llm_tools: Vec::new(),
            history: Vec::new(),
            proposals: None,
            actions: 0,
            counters: Counters::default(),
            web_socket,
            cdn_socket,
            final_sent: false,
            started: Instant::now(),
        }
    }

    fn proposals_offered(&self) -> bool {
        self.child.profile == ChildProfile::Synco && self.init.plan.is_some()
    }

    async fn load_tools(&mut self) {
        if self.child.profile == ChildProfile::Analyst {
            return;
        }
        let specs = match self.api.conv(HttpMethod::Get, "/tools", None).await {
            Ok(r) if r.ok() => tools::parse_manifest(&r.body),
            _ => Vec::new(),
        };
        let web = self.init.web.as_ref();
        self.tools = allowed_tools(
            &specs,
            &self.init.tool_policy,
            self.child.profile,
            self.web_socket.is_some(),
            web.is_some_and(|w| w.fetch),
            self.cdn_socket.is_some(),
        );
        let names: BTreeSet<String> = self.tools.keys().cloned().collect();
        self.api = Api::new(self.link.clone(), &self.init.session_id).with_child_scope(scope_of(
            &self.init,
            &self.child,
            names,
        ));
        self.llm_tools = self
            .tools
            .values()
            .map(|s| ToolDef {
                name: s.name.clone(),
                description: s.description.clone(),
                parameters: s.parameters.clone(),
            })
            .collect();
        if self.proposals_offered() {
            self.llm_tools.push(crate::plan::tool_def());
        }
    }

    fn system_prompt(&self) -> Result<String, crate::prompt::PromptError> {
        use crate::prompt::{self, Profile, PromptInput, Regime, Role, ToolFormat};
        prompt::assemble(&PromptInput {
            role: Role::Child,
            regime: Regime::Runtime,
            tool_format: ToolFormat::Native,
            mode: None,
            effort: self.init.llm.reasoning_effort,
            profile: Some(match self.child.profile {
                ChildProfile::Synco => Profile::Synco,
                ChildProfile::Web => Profile::Web,
                ChildProfile::Analyst => Profile::Analyst,
            }),
            has_deferred_tools: self.llm_tools.iter().any(|t| t.name == "find_tools"),
            subagents_allowed: false,
            resources: 0,
            dm_excerpts: 0,
            memories_injected: 0,
            memory_offered: false,
        })
    }

    /// Message de départ : la tâche (consigne du parent), les ressources, et le texte fourni à un `analyst`,
    /// enveloppé comme une donnée non fiable.
    fn first_message(&self) -> String {
        let mut text = format!("Sous-tâche :\n{}", self.child.task);
        if !self.child.refs.is_empty() {
            text.push_str("\n\nRessources (refs) : ");
            text.push_str(&self.child.refs.join(", "));
        }
        if let Some(input) = &self.child.input {
            text.push_str("\n\nTexte fourni :\n");
            text.push_str(&crate::untrusted::wrap_untrusted(&format!("subagent_input:{}", self.child.child_id), input));
        }
        text
    }

    async fn main(&mut self) -> DoneReason {
        self.load_tools().await;
        self.history.push(ChatMessage::User { content: self.first_message() });
        let max_steps = self.child.max_steps.min(self.init.limits.max_steps_per_turn).max(1);
        let deadline = after(self.started, Duration::from_secs(self.init.limits.max_turn_duration_secs));
        let mut last_text = String::new();
        for _ in 0..max_steps {
            match self.step(deadline).await {
                StepOut::Answer(text) => return self.send_final(text).await,
                StepOut::Tool(text, call) => {
                    if !text.trim().is_empty() {
                        last_text = text;
                    }
                    self.tool_call(call).await;
                }
                StepOut::Failed => return DoneReason::Failed,
                StepOut::Stopped => return DoneReason::Shutdown,
            }
        }
        let text = if last_text.is_empty() { STEPS_NOTE.to_owned() } else { format!("{last_text}\n\n{STEPS_NOTE}") };
        self.send_final(text).await
    }

    /// Unique `child_output final` (borné au résultat permis), avec les propositions s'il y en a.
    async fn send_final(&mut self, text: String) -> DoneReason {
        if self.final_sent {
            return DoneReason::Idle;
        }
        self.final_sent = true;
        let max = usize::try_from(self.child.max_result_bytes).unwrap_or(usize::MAX);
        let msg =
            ChildOutputMsg { kind: ChildOutputKind::Final, text: bound(&text, max), proposals: self.proposals.take() };
        match self.link.send(WorkerMsg::ChildOutput(msg)).await {
            Ok(()) => DoneReason::Idle,
            Err(_) => DoneReason::Shutdown,
        }
    }

    async fn delta(&self, text: &str) -> bool {
        if text.is_empty() {
            return true;
        }
        let msg = ChildOutputMsg { kind: ChildOutputKind::Delta, text: text.to_owned(), proposals: None };
        self.link.send(WorkerMsg::ChildOutput(msg)).await.is_ok()
    }

    async fn gateway_ticket(&self) -> Option<String> {
        if self.init.llm.provider != LlmProvider::Gateway {
            return None;
        }
        let r = self.api.call(HttpMethod::Post, &format!("{PREFIX}/tickets/llm"), Some(&json!({}))).await.ok()?;
        r.body.get("ticket").and_then(Value::as_str).filter(|_| r.ok()).map(str::to_owned)
    }

    /// Un appel au modèle, avec les nouveaux essais d'un échec passager (rien d'émis). Les deltas partent au
    /// superviseur par paquets ; le raisonnement n'est jamais transmis.
    async fn step(&mut self, deadline: Instant) -> StepOut {
        let Some(socket) = self.socket.clone() else { return StepOut::Failed };
        let Ok(system) = self.system_prompt() else { return StepOut::Failed };
        let mut attempt = 0usize;
        loop {
            let req = ChatRequest {
                model: self.init.llm.model.clone(),
                system: system.clone(),
                messages: self.history.clone(),
                tools: self.llm_tools.clone(),
                reasoning_effort: self.init.llm.reasoning_effort,
                max_output_tokens: self.init.limits.max_output_tokens_per_call,
                bearer: self.gateway_ticket().await,
            };
            let t0 = Instant::now();
            let (result, emitted) = self.stream(&socket, req, deadline).await;
            let latency = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
            match result {
                Ok(Some(out)) => {
                    let _ = self.link.send(WorkerMsg::Metrics(Box::new(self.counters.m))).await;
                    return out;
                }
                Ok(None) => return StepOut::Stopped,
                Err(error) => {
                    self.counters.llm_call(latency, None, None);
                    let delay = self.opts.retry_delays.get(attempt).copied();
                    match (error.retryable() && !emitted, delay) {
                        (true, Some(d)) if after(Instant::now(), d) < deadline => {
                            attempt = attempt.saturating_add(1);
                            let _ = self.link.send(log("info", "llm_retry", &[("code", json!(error.code()))])).await;
                            tokio::time::sleep(d).await;
                        }
                        _ => {
                            let _ = self.link.send(log("warn", "llm_error", &[("code", json!(error.code()))])).await;
                            return StepOut::Failed;
                        }
                    }
                }
            }
        }
    }

    /// Flux d'un appel. `Ok(None)` : arrêt demandé ; `Err` : échec (avec « du texte a été émis »).
    async fn stream(
        &mut self,
        socket: &std::path::Path,
        req: ChatRequest,
        deadline: Instant,
    ) -> (Result<Option<StepOut>, LlmError>, bool) {
        let (tx, mut rx) = mpsc::unbounded_channel::<LlmEvent>();
        let adapter = Arc::clone(&self.adapter);
        let socket = socket.to_path_buf();
        let t0 = Instant::now();
        let task = tokio::spawn(async move {
            provider::stream_completion(&socket, adapter.as_ref(), &req, |ev| tx.send(ev).is_ok()).await
        });
        let abort = task.abort_handle();
        let mut text = String::new();
        let mut pending = String::new();
        let mut calls: Vec<ChatToolCall> = Vec::new();
        let mut usage = None;
        let mut finish = FinishReason::Stop;
        let mut emitted = false;
        loop {
            tokio::select! {
                ev = rx.recv() => match ev {
                    None => break,
                    Some(LlmEvent::Text(t)) => {
                        emitted = true;
                        text.push_str(&t);
                        pending.push_str(&t);
                        if pending.len() >= DELTA_BYTES {
                            let chunk = core::mem::take(&mut pending);
                            if !self.delta(&chunk).await {
                                abort.abort();
                                return (Ok(None), emitted);
                            }
                        }
                    }
                    Some(LlmEvent::Thinking(_)) => emitted = true,
                    Some(LlmEvent::ToolCall(c)) => calls.push(c),
                    Some(LlmEvent::Usage(u)) => usage = Some(u),
                    Some(LlmEvent::Done(r)) => finish = r,
                },
                c = self.ctl.recv() => match c {
                    // Pipe fermé ou arrêt : rien n'est envoyé de plus (le superviseur tue l'enfant).
                    None | Some(Control::Shutdown(_)) => {
                        abort.abort();
                        return (Ok(None), emitted);
                    }
                    // Un enfant n'a ni boîte, ni `snapshot`, ni enfants : ignorés, jamais de réponse.
                    Some(Control::Inbox(_) | Control::Snapshot(_) | Control::Child(_)) => {}
                },
                () = tokio::time::sleep_until(deadline.into()) => {
                    abort.abort();
                    return (Err(LlmError::Timeout), emitted);
                }
            }
        }
        let result = task.await.unwrap_or(Err(LlmError::Transport));
        if let Err(e) = result {
            return (Err(e), emitted);
        }
        let latency = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.counters.llm_call(latency, usage.as_ref(), self.init.llm.pricing.as_ref());
        if !self.delta(&pending).await {
            return (Ok(None), emitted);
        }
        let call = calls.into_iter().next().filter(|_| finish == FinishReason::ToolCalls);
        let out = match call {
            Some(c) => StepOut::Tool(text, c),
            None => StepOut::Answer(text),
        };
        (Ok(Some(out)), emitted)
    }

    /// Exécute l'appel (ou le refuse) et l'ajoute à l'historique de l'enfant, avec son résultat.
    async fn tool_call(&mut self, call: ChatToolCall) {
        // Identifiant tiré par le worker : c'est aussi celui de la `signed_request` (`toolCallId` du superviseur).
        let id = call_id();
        let args = serde_json::from_str::<Value>(&call.arguments).ok().filter(Value::is_object);
        let (result, error) = match &args {
            None => (json!({ "error": "invalid_tool_arguments" }), true),
            Some(a) => match self.execute(&id, &call.name, a).await {
                Outcome::Done(v) => (v, false),
                Outcome::Failed(v) => (v, true),
                Outcome::NeedKey { .. } => (json!({ "error": KEY_NOT_DELEGATED }), true),
                Outcome::LeaseLost => (json!({ "error": "tool_failed" }), true),
            },
        };
        self.counters.tool(error);
        let max = usize::try_from(self.init.limits.max_tool_result_bytes).unwrap_or(usize::MAX);
        let content = bound(&result.to_string(), max);
        let content = match self.untrusted_label(&call.name, args.as_ref()) {
            Some(label) => crate::untrusted::wrap_untrusted(&label, &content),
            None => content,
        };
        self.history.push(ChatMessage::Assistant {
            content: None,
            tool_calls: vec![ChatToolCall { id: id.clone(), name: call.name, arguments: call.arguments }],
        });
        self.history.push(ChatMessage::Tool { tool_call_id: id, content });
    }

    fn untrusted_label(&self, name: &str, args: Option<&Value>) -> Option<String> {
        let label = self.tools.get(name)?.untrusted.clone()?;
        let file = (name == files::READ_FILE)
            .then(|| args.and_then(|a| a.get("fileId")).and_then(Value::as_str))
            .flatten()
            .filter(|id| runtime_protocol::ids::is_identifier(id));
        Some(file.map_or(label.clone(), |id| format!("{label}:{id}")))
    }

    async fn execute(&mut self, id: &str, name: &str, args: &Value) -> Outcome {
        if name == crate::plan::PROPOSE_ACTIONS && self.proposals_offered() {
            return self.propose(args);
        }
        // Hypothèse 1 : un outil hors de la liste de l'enfant (politique non `auto`, exclu, inconnu) n'est jamais
        // exécuté, quoi qu'en dise le modèle ; aucune requête ne part.
        let Some(spec) = self.tools.get(name).cloned() else {
            return Outcome::Failed(json!({ "error": TOOL_NOT_ALLOWED, "tool": name }));
        };
        if web::is_web_tool(name) {
            return web::execute(self.web_socket.as_deref(), name, args).await;
        }
        if spec.category == "server" {
            if spec.mutating {
                if self.actions >= self.child.max_actions {
                    return Outcome::Failed(json!({ "error": ACTION_LIMIT }));
                }
                self.actions = self.actions.saturating_add(1);
            }
            // Corps exactement `{ leaseEpoch, args }`, une partie, sous l'identifiant de l'appel (hypothèse 3).
            let body = json!({ "leaseEpoch": self.init.lease_epoch, "args": args });
            let path = self.api.conv_path(&format!("/tools/{name}/execute"));
            let r = self.api.call_as(id, HttpMethod::Post, &path, Some(&body)).await;
            let out = tools::server_outcome(r, spec.mutating);
            return if name == "find_tools" { self.found_tools(out) } else { out };
        }
        let ctx = ToolCtx {
            api: &self.api,
            lease_epoch: self.init.lease_epoch,
            user_id: &self.init.user_id,
            plan: None,
            cdn_socket: self.cdn_socket.as_deref(),
        };
        tools::execute(&ctx, &spec, args).await
    }

    /// Réponse de `find_tools` bornée aux outils de l'enfant (le superviseur la filtre aussi).
    fn found_tools(&self, out: Outcome) -> Outcome {
        let Outcome::Done(v) = out else { return out };
        let list: Vec<Value> = v
            .get("tools")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|t| t.get("name").and_then(Value::as_str).is_some_and(|n| self.tools.contains_key(n)))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Outcome::Done(json!({ "tools": list }))
    }

    /// `propose_actions` d'un enfant : validé, gardé pour le résultat, jamais déposé (aucune requête).
    fn propose(&mut self, args: &Value) -> Outcome {
        let Some(cfg) = self.init.plan else { return Outcome::Failed(json!({ "error": TOOL_NOT_ALLOWED })) };
        let threads: BTreeSet<String> = self.link.with_keys(|k| k.thread_ids()).into_iter().collect();
        match validate_proposals(args, &cfg, &self.init.session_id, &self.tools, threads) {
            Ok(p) => {
                let n = p.get("actions").and_then(Value::as_array).map_or(0, Vec::len);
                self.proposals = Some(p);
                Outcome::Done(json!({
                    "ok": true,
                    "actions": n,
                    "note": "Propositions jointes à ton résultat : rien n'est déposé, l'agent principal les reprend.",
                }))
            }
            Err(detail) => Outcome::Failed(json!({ "error": "plan_invalid", "detail": detail })),
        }
    }
}

/// Texte borné à `max` octets, coupé sur une frontière de caractère.
fn bound(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    const NOTE: &str = "\n[… tronqué]";
    let mut end = max.saturating_sub(NOTE.len());
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    format!("{}{NOTE}", text.get(..end).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, category: &str, mutating: bool) -> ToolSpec {
        let mut s = tools::parse_manifest(&json!([{ "name": name, "category": category, "mutating": mutating }]));
        s.remove(0)
    }

    /// Hypothèse 1 : l'enfant refuse lui-même tout outil dont la politique n'est pas `auto`.
    #[test]
    fn seuls_les_outils_auto() {
        let mut sensitive = spec("delete_task", "server", true);
        sensitive.sensitive = true;
        let mut may = spec("spawn_subagent", "client", false);
        may.may_mutate = true;
        let specs = vec![
            spec("list_spaces", "server", false),
            spec("create_task", "server", true),
            spec("read_tasks", "server", false),
            sensitive,
            spec("ask_question", "client", false),
            spec("create_thread", "client", true),
            spec("search_messages", "client", false),
            may,
        ];
        let auto = ToolPolicy::Auto;
        let policy: BTreeMap<String, ToolPolicy> = [
            ("list_spaces", auto),
            ("create_task", auto),
            ("read_tasks", ToolPolicy::Ask),
            ("delete_task", auto),
            ("ask_question", auto),
            ("create_thread", auto),
            ("spawn_subagent", auto),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
        let got: Vec<String> =
            allowed_tools(&specs, &policy, ChildProfile::Synco, false, false, false).into_keys().collect();
        // `search_messages` absent de la politique remise : refusé (fermé par défaut).
        assert_eq!(got, ["create_task", "list_spaces"]);
        assert!(allowed_tools(&specs, &policy, ChildProfile::Analyst, true, true, true).is_empty());
        let web = vec![spec("web_search", "client", false), spec("web_fetch", "client", false)];
        let wp: BTreeMap<String, ToolPolicy> =
            [("web_search".to_owned(), auto), ("web_fetch".to_owned(), auto)].into_iter().collect();
        assert_eq!(
            allowed_tools(&web, &wp, ChildProfile::Web, true, false, false).into_keys().collect::<Vec<_>>(),
            ["web_search"]
        );
        assert!(allowed_tools(&web, &wp, ChildProfile::Web, false, true, false).is_empty());
        assert!(allowed_tools(&web, &wp, ChildProfile::Synco, true, true, false).is_empty());
    }

    #[test]
    fn propositions_bornees_et_validees() {
        let cfg = pipe::PlanInit { mode: pipe::PlanMode::Plan, concurrency: 2, confirmation_timeout_secs: 3_600 };
        let sid = "0f0e0d0c-0b0a-4908-8706-050403020100";
        let one = json!({ "summary": "s", "actions": [
            { "n": 1, "kind": "server.call", "tool": "create_task", "args": { "title": "x" } } ] });
        assert_eq!(validate_proposals(&one, &cfg, sid, &BTreeMap::new(), BTreeSet::new()), Ok(one.clone()));
        let many: Vec<Value> = (1..=21)
            .map(|n| json!({ "n": n, "kind": "server.call", "tool": "create_task", "args": { "title": "x" } }))
            .collect();
        let too_many = json!({ "summary": "s", "actions": many });
        assert_eq!(validate_proposals(&too_many, &cfg, sid, &BTreeMap::new(), BTreeSet::new()), Err("proposals_limit"));
        // Référence vers une action hors du brouillon : refusée par le validateur du plan.
        let outside = json!({ "summary": "s", "actions": [
            { "n": 1, "kind": "server.call", "tool": "create_task", "args": { "title": "x" }, "after": [2],
              "argsRefs": { "title": "$2.id" } } ] });
        assert!(validate_proposals(&outside, &cfg, sid, &BTreeMap::new(), BTreeSet::new()).is_err());
        let extra = json!({ "summary": "s", "planId": "x", "actions": [] });
        assert!(validate_proposals(&extra, &cfg, sid, &BTreeMap::new(), BTreeSet::new()).is_err());
    }
}
