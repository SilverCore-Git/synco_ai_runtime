//! `spawn_subagent` côté **parent** (docs/plan/15 §2.2, §2.6, 08 §5.1, 05 §5.3 ; L17-sub-rt-2).
//!
//! 1. Arguments contrôlés ([`crate::tools::agent::spawn`]), 8 enfants par tour au plus (`subagent_limit`, l'agent
//!    continue seul) ; pour le profil `web`, la garde de fuite (10 §4.4) relit la tâche comme une requête web :
//!    une tâche qui porterait un nom de membre ou un passage lu dans l'org n'est pas confiée au web.
//! 2. **Écriture anticipée** (`mayMutate`) : l'appel est enregistré `executing` avant `child_spawn` ; au plantage, il
//!    est repris en `unknown_outcome`, jamais relancé (G6, [`super::Agent::recover`]).
//! 3. Les `child_event` deviennent des trames `subagent` (texte chiffré sous `CK`) et des `usage` (`childId`,
//!    `model`, `tier`) ; rien n'est écrit dans l'historique avant le résultat.
//! 4. Résultat : en-tête neutre du superviseur, texte et `proposals`, rendus au modèle comme une **donnée non
//!    fiable** (`<untrusted source="subagent:<profil>:<childId>">`). Les `proposals` sont **revalidées** avec le
//!    manifeste et la politique du parent (validateur du plan, 20 actions au plus) : une proposition invalide est
//!    retirée, jamais déposée ; le modèle du parent ne peut les reprendre que dans **son** `propose_actions`.
//!
//! Le parent attend la fin de l'enfant avant son étape suivante : il ne passe donc jamais en `awaiting_*` avec un
//! enfant actif (08 §5.1 règle 3). « Arrêter » envoie `child_cancel` et attend l'issue (bornée).

use std::time::{Duration, Instant};

use runtime_protocol::pipe::{ChildCancelMsg, ChildEventMsg, ChildSpawnMsg, WorkerMsg};
use serde_json::{Value, json};
use synco_e2ee::{OsRandom, RandomSource};

use super::{Agent, Flow, Stop, after, uuid};
use crate::events::{SubagentFrame, UsageOrigin};
use crate::link::Control;
use crate::provider::Usage;
use crate::tools::agent::model_access;
use crate::tools::agent::spawn::{self, SpawnArgs};
use crate::tools::web;
use crate::transcript::{PendingToolCall, ToolCall, ToolStatus};

/// Façon de lancer l'enfant d'un appel `spawn_subagent`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Launch {
    /// Sans `model` : jamais de carte.
    Plain,
    /// Premier lancement avec `model` : `model_grant_required` ouvre la carte d'accord.
    AskOnGrant,
    /// Après l'accord de l'utilisateur : `model` conservé, pas de seconde carte ; accord absent au lancement →
    /// repli sur le fournisseur de la conversation (`Refused`).
    Granted,
    /// Après refus : fournisseur de la conversation, résultat marqué `modelFallback: "refused"`.
    Refused,
}

/// Attente au plus après `child_cancel` (le superviseur tue l'enfant et rend `cancelled`).
const CANCEL_WAIT: Duration = Duration::from_secs(35);
/// Marge au-delà des plafonds du superviseur (file ≤ 600 s, enfant ≤ 600 s) avant de tenir l'enfant pour perdu.
const SPAWN_MARGIN: Duration = Duration::from_secs(60);
/// Note jointe à un refus de modèle (15 §6.6) qui subsiste après la carte (accord non lu, modèle hors liste).
const GRANT_NOTE: &str = "L'autre fournisseur ou modèle demandé n'est pas utilisable (accord de l'utilisateur absent ou \
                          modèle hors liste) : relance la sous-tâche sans 'model' (modèle de la conversation).";
/// Note jointe au refus de plafond.
const LIMIT_NOTE: &str = "Limite de sous-agents atteinte (ou sous-agents désactivés) : continue seul.";

/// Identifiant d'enfant : 12 caractères `[a-z0-9]`.
fn child_id() -> String {
    let mut b = [0u8; 12];
    let _ = OsRandom.fill(&mut b);
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    b.iter()
        .map(|x| {
            let i = usize::from(*x).checked_rem(ALPHABET.len()).unwrap_or(0);
            ALPHABET.get(i).map_or('0', |c| char::from(*c))
        })
        .collect()
}

/// Ce que le parent sait de l'enfant pendant qu'il tourne.
#[derive(Default)]
struct Live {
    /// `model_grant_required` rend la main à `launch` (marqueur `Pending`) au lieu d'un échec : carte d'accord au
    /// premier lancement (PC156), repli sur le fournisseur de la conversation après l'accord (15 §6.6.4) ; faux au
    /// repli, qui n'a plus de `model` (pas de boucle).
    ask_access: bool,
    model: Option<String>,
    tier: Option<String>,
    actions: u64,
    tokens: u64,
}

/// `failed.code` → état de la trame `subagent`.
fn state_of(code: &str) -> &'static str {
    match code {
        "cancelled" => "cancelled",
        "budget_exceeded" => "budget_exceeded",
        "timeout" => "timeout",
        _ => "failed",
    }
}

/// Source de l'enveloppe `<untrusted>` du résultat d'un enfant (15 §2.6).
#[must_use]
pub fn untrusted_label(args: &Value, result: Option<&Value>) -> String {
    let profile =
        args.get("profile").and_then(Value::as_str).filter(|p| spawn::profile(p).is_some()).unwrap_or("unknown");
    let child = result
        .and_then(|r| r.get("childId"))
        .and_then(Value::as_str)
        .filter(|c| (1..=16).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
    match child {
        Some(c) => format!("subagent:{profile}:{c}"),
        None => format!("subagent:{profile}"),
    }
}

impl Agent {
    /// `spawn_subagent` est-il offert au modèle ? (Présent au manifeste : politique `subagents` autorisée, PC146.)
    pub(super) fn subagents_offered(&self) -> bool {
        self.llm_tools.iter().any(|t| t.name == spawn::SPAWN_SUBAGENT)
    }

    /// Exécute un appel `spawn_subagent` tout juste produit par le modèle (dans `messages[idx]`).
    pub(super) async fn spawn_subagent(&mut self, idx: usize, tc: ToolCall) -> Result<Flow, Stop> {
        let args = match spawn::validate(&tc.arguments) {
            Ok(a) => a,
            Err(code) => return self.refuse_spawn(&tc, json!({ "error": code })).await,
        };
        if self.subagents_in_turn >= spawn::MAX_PER_TURN {
            return self.refuse_spawn(&tc, json!({ "error": "subagent_limit", "note": LIMIT_NOTE })).await;
        }
        if args.profile == runtime_protocol::pipe::ChildProfile::Web && !self.web_task_clear(&tc, &args).await? {
            return self.refuse_spawn(&tc, json!({ "error": "web_guard_refused", "note": "La tâche contient des données de l'organisation : fais cette recherche toi-même, l'utilisateur la confirmera." })).await;
        }
        self.subagents_in_turn = self.subagents_in_turn.saturating_add(1);
        let mid = self.messages.get(idx).map(|m| m.id.clone()).unwrap_or_default();
        let mode = if args.model.is_some() { Launch::AskOnGrant } else { Launch::Plain };
        self.launch(&mid, tc, args, mode).await
    }

    /// Lance (ou relance, après la réponse de la carte) l'enfant de l'appel `tc`. L'enfant d'un lancement refusé pour
    /// `model_grant_required` n'a **jamais démarré** : le relancer après la décision de l'utilisateur, ou sur le
    /// fournisseur de la conversation quand l'accord a disparu entre « Autoriser » et le lancement (15 §6.6.4), n'est
    /// pas la relance d'un outil mutant à l'issue inconnue (G6), et chaque lancement reste une écriture anticipée.
    /// Aucune autre relance automatique.
    async fn launch(&mut self, mid: &str, tc: ToolCall, mut args: SpawnArgs, mut mode: Launch) -> Result<Flow, Stop> {
        let mid = mid.to_owned();
        loop {
            let cid = child_id();
            // Écriture anticipée (08 §5.1 règle 1) : `executing` enregistré avant `child_spawn`.
            if let Some(t) = self.find_call_mut(&tc.id) {
                t.status = ToolStatus::Executing;
            }
            self.persist("running", None).await?;
            let executing = ToolCall { status: ToolStatus::Executing, ..tc.clone() };
            self.em.tool_call(&mid, &executing, false).await?;
            let profile = args.profile.as_str();
            let frame = SubagentFrame {
                tool_call_id: &tc.id,
                child_id: &cid,
                profile,
                state: "queued",
                title: Some(&args.title),
                ..SubagentFrame::default()
            };
            self.em.subagent(&mid, &frame).await?;
            let msg = ChildSpawnMsg {
                child_id: cid.clone(),
                parent_tool_call_id: tc.id.clone(),
                profile: args.profile,
                title: args.title.clone(),
                task: args.task.clone(),
                refs: args.refs.clone(),
                difficulty: args.difficulty.clone(),
                input: args.input.clone(),
                model: args.model.clone(),
            };
            self.link.send(WorkerMsg::ChildSpawn(msg)).await?;
            let grant_check = matches!(mode, Launch::AskOnGrant | Launch::Granted);
            let outcome = self.await_child(&mid, &tc, &cid, &args, grant_check).await?;
            let Some((status, mut result)) = outcome else {
                // Arrêt du worker : l'appel reste `executing`, repris en `unknown_outcome` par le prochain worker.
                self.persist("running", None).await?;
                return Ok(Flow::Shutdown);
            };
            if status == ToolStatus::Pending {
                if mode == Launch::Granted {
                    // Accord absent au lancement (retiré, expiré, `once` déjà consommé) : repli défini sur le
                    // fournisseur de la conversation (15 §6.6.4), jamais une seconde carte ni un échec.
                    args.model = None;
                    mode = Launch::Refused;
                    continue;
                }
                return self.ask_model_access(&mid, &tc, &args).await;
            }
            if mode == Launch::Refused {
                crate::json_set(&mut result, "modelFallback", json!("refused"));
            }
            self.close_call(&tc.id, &tc.name, status, result).await?;
            self.persist("running", None).await?;
            return Ok(Flow::Continue);
        }
    }

    /// Carte `request_model_access` (15 §6.6.3, PC140, PC156) : le parent présente la demande à l'utilisateur au lieu
    /// de rendre une erreur. Le worker s'arrête (P3) ; l'appel `spawn_subagent` reste en attente (`pending`, sans
    /// résultat), l'attente porte son identifiant. L'**appareil** écrit l'accord par la route utilisateur puis dépose
    /// la réponse ; le runtime ne crée jamais d'accord. Le mode autonome ne dispense pas de la carte.
    async fn ask_model_access(&mut self, mid: &str, tc: &ToolCall, args: &SpawnArgs) -> Result<Flow, Stop> {
        let Some(model) = &args.model else { return Ok(Flow::Continue) };
        let req = model_access::ModelAccessRequest {
            provider: model.provider.clone(),
            model_id: model.model_id.clone(),
            title: args.title.chars().take(model_access::MAX_TITLE_CHARS).collect(),
        };
        let card = model_access::card(&req);
        if let Some(t) = self.find_call_mut(&tc.id) {
            t.status = ToolStatus::Pending;
        }
        self.pending = Some(PendingToolCall {
            id: tc.id.clone(),
            name: model_access::REQUEST_MODEL_ACCESS.to_owned(),
            args: card.clone(),
            category: "client".to_owned(),
            mutating: false,
            interactive: true,
            plan_id: None,
            guard: None,
            nonce: crate::transcript::new_nonce(),
            accepted: false,
        });
        let shown = ToolCall {
            id: tc.id.clone(),
            name: model_access::REQUEST_MODEL_ACCESS.to_owned(),
            arguments: card,
            category: "client".to_owned(),
            mutating: false,
            status: ToolStatus::Pending,
        };
        self.em.tool_call(mid, &shown, true).await?;
        self.persist("awaiting_user", None).await?;
        self.push("AI_AWAITING_USER").await;
        Ok(Flow::Awaiting)
    }

    /// Réponse de la carte (`answer`, valeur `{"choice": …}`) : accord écrit par l'appareil → relance avec `model`
    /// (le superviseur relit l'accord dans l'API) ; refus, valeur illisible → repli sur le fournisseur de la
    /// conversation (`modelFallback: "refused"`, 15 §6.6.4).
    pub(super) async fn resume_after_model_access(&mut self, call: &str, answer: &str) -> Result<Flow, Stop> {
        let decision = serde_json::from_str::<Value>(answer)
            .map_or(model_access::Decision::Refuse, |v| model_access::parse_answer(&v));
        if !self.awaits_model_access(call) {
            return Ok(Flow::Continue);
        }
        let Some(tc) = self.find_call_mut(call).map(|t| t.clone()) else { return Ok(Flow::Continue) };
        let mid = self.assistant_of(call).unwrap_or_default();
        let Ok(mut args) = spawn::validate(&tc.arguments) else {
            self.close_call(&tc.id, &tc.name, ToolStatus::Error, json!({ "error": spawn::INVALID })).await?;
            return Ok(Flow::Continue);
        };
        let mode = match decision {
            model_access::Decision::Allow(_) => Launch::Granted,
            model_access::Decision::Refuse => {
                args.model = None;
                Launch::Refused
            }
        };
        self.launch(&mid, tc, args, mode).await
    }

    /// G6 : une réponse de carte d'accord ne relance qu'un `spawn_subagent` **réellement** en attente. L'attente
    /// (`pendingToolCall` : identifiant, nom, `interactive` en clair) et le dépôt `answer:{tcid}` sont servis par
    /// l'API : un serveur pourrait viser un appel déjà terminé et rejouer une ancienne réponse chiffrée. Exige un appel
    /// `spawn_subagent` au statut `pending` et **aucun** message `tool` pour lui ; sinon `stale_decision`.
    pub(super) fn awaits_model_access(&self, call: &str) -> bool {
        // Tout message qui porte ce `tool_call_id` (un résultat `tool`, quel que soit le rôle servi) clôt l'appel.
        let answered = self.messages.iter().any(|m| m.tool_call_id.as_deref() == Some(call));
        let pending = self
            .messages
            .iter()
            .rev()
            .flat_map(|m| m.tool_calls.iter())
            .find(|tc| tc.id == call)
            .is_some_and(|tc| tc.name == spawn::SPAWN_SUBAGENT && tc.status == ToolStatus::Pending);
        pending && !answered
    }

    async fn refuse_spawn(&mut self, tc: &ToolCall, result: Value) -> Result<Flow, Stop> {
        self.close_call(&tc.id, &tc.name, ToolStatus::Error, result).await?;
        self.persist("running", None).await?;
        Ok(Flow::Continue)
    }

    /// Garde de fuite sur la tâche d'un enfant `web` (10 §4.4) : mêmes noms et mêmes passages que pour un appel web
    /// du parent. Indisponible (noms, aléa) : refus.
    async fn web_task_clear(&mut self, tc: &ToolCall, args: &SpawnArgs) -> Result<bool, Stop> {
        let (Some(names), Ok(mut g)) = (self.web_member_names().await?, web::guard::Guard::with_os_key()) else {
            return Ok(false);
        };
        g.add_names(names.iter().map(String::as_str));
        let specs = &self.specs;
        let untrusted_of = |n: &str| specs.iter().find(|s| s.name == n).and_then(|s| s.untrusted.clone());
        let _ = web::scan(&self.messages, &tc.id, untrusted_of, &mut g);
        Ok(g.check(&args.task).is_clear() && g.check(&args.title).is_clear())
    }

    /// Attend l'issue de l'enfant en relayant ses évènements. `None` : arrêt du worker (l'issue reste inconnue).
    async fn await_child(
        &mut self,
        mid: &str,
        tc: &ToolCall,
        cid: &str,
        args: &SpawnArgs,
        ask_access: bool,
    ) -> Result<Option<(ToolStatus, Value)>, Stop> {
        let turn = Duration::from_secs(self.init.limits.max_turn_duration_secs.clamp(1, 600));
        let mut deadline =
            after(Instant::now(), turn.saturating_add(Duration::from_secs(600)).saturating_add(SPAWN_MARGIN));
        let mut cancelled = false;
        let mut live = Live { ask_access, ..Live::default() };
        loop {
            let c = tokio::select! {
                c = self.ctl.recv() => c,
                () = tokio::time::sleep_until(deadline.into()) => {
                    if !cancelled {
                        // Jamais d'attente sans fin : l'enfant est arrêté, puis tenu pour perdu.
                        let _ = self.link.send(WorkerMsg::ChildCancel(ChildCancelMsg { child_id: cid.to_owned() })).await;
                    }
                    let frame = self.frame(tc, cid, args, "timeout", &live);
                    self.em.subagent(mid, &frame).await?;
                    return Ok(Some((ToolStatus::Error, json!({ "childId": cid, "state": "timeout", "error": "timeout" }))));
                }
            };
            match c {
                None => return Err(Stop::Pipe),
                Some(Control::Child(ev)) if ev.child_id == cid => {
                    if let Some(done) = self.child_event(mid, tc, cid, args, &mut live, ev).await? {
                        return Ok(Some(done));
                    }
                }
                // Évènement d'un enfant d'avant (reprise, enfant déjà clos) : ignoré.
                Some(Control::Child(_)) => {}
                Some(Control::Shutdown(s)) => {
                    self.shutdown = Some(s);
                    let _ = self.link.send(WorkerMsg::ChildCancel(ChildCancelMsg { child_id: cid.to_owned() })).await;
                    return Ok(None);
                }
                Some(Control::Inbox(items)) => {
                    self.enqueue_ws(items);
                    let cancel = self.queue.iter().any(|(_, f)| f.get("t").and_then(Value::as_str) == Some("cancel"));
                    if cancel && !cancelled {
                        // « Arrêter » (PC70) : l'enfant est arrêté ; l'annulation de la conversation suit à l'étape
                        // suivante, une fois l'appel clos.
                        cancelled = true;
                        let _ =
                            self.link.send(WorkerMsg::ChildCancel(ChildCancelMsg { child_id: cid.to_owned() })).await;
                        deadline = after(Instant::now(), CANCEL_WAIT);
                    }
                }
                Some(Control::Snapshot(id)) => self.snapshot(&id).await?,
            }
        }
    }

    fn frame<'a>(
        &self,
        tc: &'a ToolCall,
        cid: &'a str,
        args: &'a SpawnArgs,
        state: &'a str,
        live: &'a Live,
    ) -> SubagentFrame<'a> {
        SubagentFrame {
            tool_call_id: &tc.id,
            child_id: cid,
            profile: args.profile.as_str(),
            state,
            model: live.model.as_deref(),
            tier: live.tier.as_deref(),
            title: None,
            delta: None,
            actions: Some(live.actions),
            tokens: Some(live.tokens),
        }
    }

    /// Un `child_event` de l'enfant attendu ; `Some` à sa fin (`done`, `failed`).
    async fn child_event(
        &mut self,
        mid: &str,
        tc: &ToolCall,
        cid: &str,
        args: &SpawnArgs,
        live: &mut Live,
        ev: ChildEventMsg,
    ) -> Result<Option<(ToolStatus, Value)>, Stop> {
        let f = &ev.fields;
        let text = |k: &str| f.get(k).and_then(Value::as_str).map(str::to_owned);
        match ev.kind.as_str() {
            "queued" => {
                let frame = self.frame(tc, cid, args, "queued", live);
                self.em.subagent(mid, &frame).await?;
            }
            "started" => {
                live.model = text("model");
                live.tier = text("tier");
                let frame = self.frame(tc, cid, args, "running", live);
                self.em.subagent(mid, &frame).await?;
            }
            "delta" => {
                if let Some(t) = text("text").filter(|t| !t.is_empty()) {
                    let frame = SubagentFrame { delta: Some(&t), ..self.frame(tc, cid, args, "running", live) };
                    self.em.subagent(mid, &frame).await?;
                }
            }
            "tool" => {
                let auto = f.get("auto").and_then(Value::as_bool).unwrap_or(false);
                if auto && text("state").as_deref() == Some("executing") {
                    live.actions = live.actions.saturating_add(1);
                    let frame = self.frame(tc, cid, args, "running", live);
                    self.em.subagent(mid, &frame).await?;
                }
            }
            "usage" => {
                let n = |k: &str| f.get(k).and_then(Value::as_u64);
                let (p, c) = (n("promptTokens").unwrap_or(0), n("completionTokens").unwrap_or(0));
                let total = p.saturating_add(c);
                live.tokens = live.tokens.saturating_add(total);
                // Tokens de l'enfant imputés au tour et à la conversation du parent (15 §6.8, G5).
                self.conv_tokens = self.conv_tokens.saturating_add(total);
                self.child_turn_tokens = self.child_turn_tokens.saturating_add(total);
                let u = Usage {
                    prompt_tokens: Some(p),
                    completion_tokens: Some(c),
                    total_tokens: Some(total),
                    reasoning_tokens: None,
                };
                let (model, tier) = (text("model"), text("tier"));
                let origin = UsageOrigin { model: model.as_deref(), tier: tier.as_deref(), child_id: Some(cid) };
                self.em.usage_of(mid, &u, &origin).await?;
            }
            "done" => {
                let header = f.get("header").cloned().unwrap_or(Value::Null);
                let mut result = json!({
                    "childId": cid,
                    "state": "done",
                    "header": header,
                    "result": text("result").unwrap_or_default(),
                });
                if let Some(p) = f.get("proposals") {
                    match self.revalidate_proposals(p, &tc.id).await {
                        Ok(p) => crate::json_set(&mut result, "proposals", p),
                        Err(detail) => crate::json_set(&mut result, "proposalsRejected", json!(detail)),
                    }
                }
                self.tool_frame_end(mid, tc, cid, args, "done", live).await?;
                return Ok(Some((ToolStatus::Done, result)));
            }
            "failed" => {
                let code = text("code").unwrap_or_else(|| "failed".to_owned());
                if code == "model_grant_required" && live.ask_access {
                    // Pas d'échec : la carte d'accord (PC156). Marqueur `Pending`, repris par `launch`.
                    return Ok(Some((ToolStatus::Pending, Value::Null)));
                }
                let state = state_of(&code);
                let mut result = json!({
                    "childId": cid,
                    "state": state,
                    "error": code,
                    "header": f.get("header").cloned().unwrap_or(Value::Null),
                });
                match code.as_str() {
                    "model_grant_required" | "model_not_allowed" => {
                        crate::json_set(&mut result, "note", json!(GRANT_NOTE))
                    }
                    "subagent_limit" => crate::json_set(&mut result, "note", json!(LIMIT_NOTE)),
                    _ => {}
                }
                self.tool_frame_end(mid, tc, cid, args, state, live).await?;
                return Ok(Some((ToolStatus::Error, result)));
            }
            _ => {}
        }
        Ok(None)
    }

    async fn tool_frame_end(
        &mut self,
        mid: &str,
        tc: &ToolCall,
        cid: &str,
        args: &SpawnArgs,
        state: &str,
        live: &Live,
    ) -> Result<(), Stop> {
        let frame = self.frame(tc, cid, args, state, live);
        self.em.subagent(mid, &frame).await?;
        Ok(())
    }

    /// Hypothèse 5 de la relecture L17-sub-rt-1 : les `proposals` d'un enfant sont non fiables. Elles ne passent
    /// que si le validateur du plan les accepte avec le manifeste, la politique et les faits **du parent** (20
    /// actions au plus) ; elles restent une donnée pour le modèle, jamais un plan déposé.
    async fn revalidate_proposals(&self, p: &Value, call: &str) -> Result<Value, &'static str> {
        let cfg = self.init.plan.ok_or("plan_unavailable")?;
        let n = p.get("actions").and_then(Value::as_array).map_or(0, Vec::len);
        if n == 0 || n > super::child::MAX_PROPOSALS {
            return Err("proposals_limit");
        }
        let facts = self.executor_facts(p, cfg.mode).await;
        let ids = (uuid(), self.init.session_id.clone(), call.to_owned());
        let secs = now_secs();
        crate::plan::propose(p, (&ids.0, &ids.1, &ids.2), secs, &cfg, &self.specs, &self.init.tool_policy, &facts)?;
        Ok(p.clone())
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}
