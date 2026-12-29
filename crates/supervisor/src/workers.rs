//! Lancement et conduite d'un worker (docs/plan/06 §8) : bail pris **avant** le lancement, puis
//! `init` → `ready` → clés (trames `0x02`) → `start` ; relais des `signed_request` (signés par le
//! superviseur, chemins en liste fermée) ; diffusion des évènements sans les lire.

use std::sync::Arc;
use std::time::{Duration, Instant};

use runtime_protocol::client::check_worker_event;
use runtime_protocol::pipe::{
    self, Empty, Frame, KeyEntry, KeyFrame, KeyKind, KeyOp, SignedRequest, SignedResponse, SupervisorMsg, WorkerMsg,
};
use synco_e2ee::encoding::{b64, from_b64};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{mpsc, watch};

use crate::api::{ApiError, Method};
use crate::clock::now_secs;
use crate::launcher::{ResourceLimits, WorkerIo, WorkerSpec};
use crate::ratelimit::TokenBucket;
use crate::runtime::Runtime;
use crate::state::{ToWorker, WorkerHandle, WorkerState};

const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// Relevé de la consommation du cgroup d'un worker pour le dashboard (docs/plan/11).
const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

const fn done_reason(r: pipe::DoneReason) -> &'static str {
    match r {
        pipe::DoneReason::Idle => "idle",
        pipe::DoneReason::Awaiting => "awaiting",
        pipe::DoneReason::Failed => "failed",
        pipe::DoneReason::Cancelled => "cancelled",
        pipe::DoneReason::Shutdown => "shutdown",
    }
}

/// Tue le worker après `delay` (si l'arrêt demandé n'a pas suffi).
pub fn kill_after(kill: watch::Sender<bool>, delay: Duration) {
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        let _ = kill.send(true);
    });
}

/// Chemins qu'un worker peut faire signer (06 §4) : sa conversation, les données E2EE, le ticket
/// LLM, les entrées de la délégation de **son** propriétaire. Aucun `..`, `//`, `%`.
#[must_use]
pub fn worker_path_allowed(path: &str, session_id: &str, owner_delegation: Option<&str>) -> bool {
    let plain = path.starts_with("/api/runtime/v1/")
        && !path.contains("..")
        && !path.contains("//")
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_:.?=&".contains(&b));
    if !plain {
        return false;
    }
    let conv = format!("/api/runtime/v1/conversations/{session_id}");
    let conv_ok =
        path.strip_prefix(&conv).is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || rest.starts_with('?'));
    let deleg_ok = owner_delegation.is_some_and(|d| path == format!("/api/runtime/v1/delegations/{d}/entries"));
    conv_ok || path.starts_with("/api/runtime/v1/e2ee/") || path == "/api/runtime/v1/tickets/llm" || deleg_ok
}

/// Lance le worker d'une conversation, si les conditions sont réunies. Erreur = code de journal.
pub async fn launch(rt: &Arc<Runtime>, session_id: &str) -> Result<(), &'static str> {
    if rt.is_shutting_down() {
        return Err("shutting_down");
    }
    if rt.in_crash_loop(session_id).await {
        return Err("worker_crash_loop");
    }
    // 1. Réserver la place (sous verrou).
    let (user_id, auth_id) = {
        let mut st = rt.state.lock().await;
        if st.org_id.is_none() || st.shutting_down {
            return Err("not_paired");
        }
        let auth = st.auths.get(session_id).cloned().ok_or("authorization_unknown")?;
        if !st.vault.has_conversation_key(&auth.user_id, session_id, now_secs()) {
            return Err("conv_key_missing");
        }
        if st.convs.get(session_id).is_some_and(|c| c.worker.is_active()) {
            return Err("already_running");
        }
        // Les enfants occupent des places du plafond global (au plus la moitié, 15 §2.5).
        if st.active_workers().saturating_add(crate::children::lock(rt).running_total()) >= rt.config.limits.max_workers
        {
            return Err("runtime_full");
        }
        if st.active_workers_of(&auth.user_id) >= rt.config.limits.max_workers_per_user {
            return Err("user_full");
        }
        let conv = rt.conv_entry(&mut st, session_id, &auth);
        if conv.user_id != auth.user_id {
            return Err("owner_mismatch");
        }
        conv.worker = WorkerState::Launching;
        (auth.user_id, auth.auth_id)
    };
    let release_slot = |rt: Arc<Runtime>, session: String| async move {
        let mut st = rt.state.lock().await;
        if let Some(c) = st.convs.get_mut(&session)
            && matches!(c.worker, WorkerState::Launching)
        {
            c.worker = WorkerState::None;
        }
        drop(st);
        rt.wake.notify_one();
    };
    // 2. Bail (07 §4) avant tout lancement. L'instant précède la lecture de `webAllowed` (course avec
    // `feature.revoked`, vérifiée par le proxy web à `serve`).
    let granted_at = std::time::Instant::now();
    let lease = match rt.api.take_lease(session_id, &auth_id).await {
        Ok(l) => l,
        Err(e) => {
            release_slot(Arc::clone(rt), session_id.to_owned()).await;
            return Err(if e.code() == Some("lease_conflict") { "lease_conflict" } else { "lease_failed" });
        }
    };
    // 3. Paramètres et clés (sous verrou), puis lancement.
    let prepared = {
        let st = rt.state.lock().await;
        rt.build_init(&st, session_id, &user_id, &auth_id, lease.lease_epoch)
    };
    let (mut init, keys, llm) = match prepared {
        Ok(p) => p,
        Err(code) => {
            if code != "init_unavailable" {
                // Fournisseur LLM non configuré dans le runtime (ou URL de passerelle refusée) : la
                // conversation échoue clairement au lieu d'être relancée en boucle, avec
                // `provider_not_configured` (Q30, spec API §14.3), distinct de `provider_error` ; la
                // cause exacte est dans le journal du runtime.
                tracing::warn!(code, "conversation refusée : fournisseur LLM non utilisable");
                let _ = rt
                    .api
                    .write_status(session_id, &auth_id, lease.lease_epoch, "failed", Some("provider_not_configured"))
                    .await;
            }
            let _ = rt.api.release_lease(session_id, &auth_id, lease.lease_epoch).await;
            release_slot(Arc::clone(rt), session_id.to_owned()).await;
            return Err(code);
        }
    };
    let l = &rt.config.limits;
    let spec = WorkerSpec {
        session_id: session_id.to_owned(),
        user_id: user_id.clone(),
        resources: ResourceLimits {
            memory_max_bytes: l.worker_memory_max_mib.saturating_mul(1024 * 1024),
            cpu_max_percent: l.worker_cpu_percent,
            pids_max: l.worker_pids_max,
        },
        web: None,
        cdn: None,
        llm,
        child: false,
    };
    // Ensemble de modèles partagé avec le mandataire : suit `llm-policy` tant que le worker vit (15 §6.7).
    let models = spec.llm.as_ref().map(|r| (r.provider.clone(), r.allowed_models.clone()));
    // Outils web (10 §4.2, 12 §11.2) : bail `webAllowed` ET proxy configuré ET route LLM (le socket vit à
    // côté de `llm.sock`). Sinon pas de socket et le worker ne montre aucun outil web.
    let web = rt.launcher.web_tools().filter(|_| lease.features.web_allowed && spec.llm.is_some());
    init.web = Some(runtime_protocol::pipe::WebInit {
        available: web.is_some(),
        provider: web.map(|w| w.provider.to_owned()),
        fetch: web.is_some_and(|w| w.fetch),
    });
    // Relais CDN (10 §4.3) : lanceur configuré ET route LLM (le socket vit à côté de `llm.sock`).
    let cdn = rt.launcher.cdn_relay() && spec.llm.is_some();
    init.cdn_relay = cdn;
    let spec = WorkerSpec {
        web: web.map(|_| crate::sandbox::web_proxy::WebRoute {
            user_id: user_id.clone(),
            window_secs: init.limits.max_turn_duration_secs,
            granted_at,
        }),
        cdn: cdn.then(|| crate::sandbox::cdn_proxy::CdnRoute {
            user_id: user_id.clone(),
            window_secs: init.limits.max_turn_duration_secs,
            granted_at,
        }),
        ..spec
    };
    // Route du parent (fournisseur, URL, compteur de la conversation) : reprise par ses enfants (15 §2.5, §6.7).
    let parent_route = spec.llm.clone();
    let spawned = match rt.launcher.spawn(spec).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(code = e.0, "lancement du worker impossible");
            let _ = rt.api.release_lease(session_id, &auth_id, lease.lease_epoch).await;
            release_slot(Arc::clone(rt), session_id.to_owned()).await;
            return Err("spawn_failed");
        }
    };
    let (tx, rx) = mpsc::channel::<ToWorker>(256);
    let (kill_tx, kill_rx) = watch::channel(false);
    {
        let mut st = rt.state.lock().await;
        let Some(conv) = st.convs.get_mut(session_id) else {
            let _ = kill_tx.send(true);
            return Err("conversation_gone");
        };
        conv.buffer.clear();
        conv.status = "running".to_owned();
        conv.worker = WorkerState::Running(Box::new(WorkerHandle {
            tx: tx.clone(),
            kill: kill_tx.clone(),
            epoch: lease.lease_epoch,
            last_seq: 0,
            started: false,
            models,
            metrics: None,
            requests: TokenBucket::new(l.worker_signed_requests_per_sec, l.worker_signed_requests_burst),
            in_flight: Arc::new(tokio::sync::Semaphore::new(crate::state::RELAY_IN_FLIGHT_PER_WORKER)),
            uploads: Default::default(),
            created_keys: 0,
            created_threads: Default::default(),
            signed_messages: 0,
            signed_references: Default::default(),
        }));
        // Sous-agents (15 §2.5) : politique `subagents` du bail, `maxSubagentsPerTurn` de l'org (absent = 8).
        let max_per_turn = st.policy.as_ref().and_then(|p| p.runtime.limits.max_subagents_per_turn).unwrap_or(8);
        // Plafond du palier `strong` par tour (15 §6.8) : absent = aucun plafond (API ancienne, comportement d'avant).
        let max_strong_tokens =
            st.policy.as_ref().and_then(|p| p.runtime.limits.max_strong_tokens_per_turn).unwrap_or(u64::MAX);
        crate::children::register_parent(
            rt,
            session_id,
            crate::children::ParentInfo {
                epoch: lease.lease_epoch,
                user_id: user_id.clone(),
                auth_id: auth_id.clone(),
                tx: tx.clone(),
                init: init.clone(),
                route: parent_route,
                subagents_allowed: lease.features.subagents_allowed.into(),
                web_allowed: lease.features.web_allowed,
                granted_at,
                cdn,
                max_per_turn,
                max_strong_tokens,
                strong_used: std::sync::atomic::AtomicU64::new(0),
            },
        );
    }
    tracing::info!(code = "worker_launched", launcher = rt.launcher.name(), epoch = lease.lease_epoch, "worker lancé");
    let rt2 = Arc::clone(rt);
    let session = session_id.to_owned();
    tokio::spawn(async move {
        drive(rt2, session, user_id, auth_id, spawned, init, keys, tx, rx, kill_rx).await;
    });
    Ok(())
}

pub(crate) async fn writer(mut wr: WriteHalf<Box<dyn WorkerIo>>, mut rx: mpsc::Receiver<ToWorker>) {
    while let Some(msg) = rx.recv().await {
        let res = match msg {
            ToWorker::Json(m) => pipe::write_json(&mut wr, &m).await,
            ToWorker::Keys(k) => pipe::write_keys(&mut wr, &k).await,
        };
        match res {
            // Une trame refusée à l'encodage (trop grande) n'est jamais une raison de fermer le
            // pipe : elle est abandonnée (le relais n'en produit pas, cf. `SignedResponse::split`).
            Err(pipe::PipeError::BadFrame | pipe::PipeError::BadMessage | pipe::PipeError::BadKeys) => {
                tracing::warn!(code = "pipe_frame_dropped", "trame vers le worker abandonnée");
            }
            Err(_) => break,
            Ok(()) => {}
        }
    }
}

async fn read_msg(rd: &mut ReadHalf<Box<dyn WorkerIo>>) -> Result<WorkerMsg, pipe::PipeError> {
    match read_incoming(rd).await? {
        Incoming::Msg(m) => Ok(m),
        // Avant `start`, le worker n'envoie aucune clé.
        Incoming::CreatedKey(_) => Err(pipe::PipeError::BadMessage),
    }
}

/// Trame reçue du worker.
enum Incoming {
    Msg(WorkerMsg),
    /// Seule trame `0x02` admise d'un worker : la clé d'un salon qu'il vient de créer (L07).
    CreatedKey(KeyFrame),
}

async fn read_incoming(rd: &mut ReadHalf<Box<dyn WorkerIo>>) -> Result<Incoming, pipe::PipeError> {
    match pipe::read_frame(rd).await? {
        Frame::Json(j) => pipe::decode_json(&j).map(Incoming::Msg),
        Frame::Keys(k) => {
            let frame = KeyFrame::decode(&k)?;
            if frame.is_created_thread_key() { Ok(Incoming::CreatedKey(frame)) } else { Err(pipe::PipeError::BadKeys) }
        }
    }
}

/// Clé de salon créée par le worker (`create_thread`, 03 §10, §10.1) : le superviseur calcule
/// l'engagement depuis la clé, signe l'enveloppe `rt1` avec `csk` et chiffre l'entrée sous `DK` de la
/// délégation **du propriétaire**. Il n'installe pas la clé dans le coffre : elle y entrera par le
/// chemin normal (`delegation.entries_added` après la pose de l'entrée par le worker). Borné à
/// [`pipe::MAX_CREATED_KEYS_PER_WORKER`] par worker, et réservé aux salons dont **ce** worker a
/// relayé la création réussie (`POST /e2ee/threads`, id lu dans la réponse 2xx), une clé par salon :
/// un worker compromis ne peut pas faire signer `rt1` pour un salon quelconque.
///
/// Délégation : le superviseur ne connaît que la délégation courante du propriétaire (une par
/// utilisateur dans le coffre), pas le `delegationId` de l'autorisation que l'API contrôle (04 §4.3,
/// contrôle 7 ; l'API met l'autorisation à jour au remplacement de la délégation). Si les deux
/// diffèrent un instant, l'échec est **fermé** : l'API refuse la signature (octets signés avec un
/// autre `delegationId`, `400`) et l'entrée (`/delegations/<autre>/entries` → `out_of_scope`) ; le
/// salon reste en TOFU (03 §10.1), aucune enveloppe fausse n'est posée.
pub(crate) async fn created_key(
    rt: &Arc<Runtime>,
    session: &str,
    user_id: &str,
    frame: &KeyFrame,
) -> pipe::CreatedKeyMsg {
    let Some(entry) = frame.entries.first() else {
        return created_key_error("", "created_key_failed");
    };
    let reference = entry.reference.clone();
    let mut st = rt.state.lock().await;
    // 12 §10.3 : pas de signature `rt1` sans mandat **vérifié** v2 `auto` (et `autonomy.allowed`) ;
    // contrôlé avant toute consommation de l'état du worker.
    let allowed = rt.config.autonomy.allowed;
    let non_autonomous = st
        .vault
        .get(user_id)
        .filter(|d| d.exp() > now_secs())
        // Pas de délégation (retirée ou expirée) : refus avant de consommer `created_threads`.
        .is_none_or(|d| d.effective_mode(allowed) != synco_e2ee::delegation::MandateMode::Auto);
    if non_autonomous {
        return created_key_error(&reference, "autonomy_required");
    }
    let Some(WorkerState::Running(w)) = st.convs.get_mut(session).map(|c| &mut c.worker) else {
        return created_key_error(&reference, "created_key_failed");
    };
    if w.created_keys >= pipe::MAX_CREATED_KEYS_PER_WORKER {
        return created_key_error(&reference, "created_key_limit");
    }
    // Seulement un salon dont CE worker a relayé la création réussie, et une seule clé par salon.
    if !w.created_threads.remove(&reference) {
        return created_key_error(&reference, "created_key_unknown_thread");
    }
    w.created_keys = w.created_keys.saturating_add(1);
    let Some(delegation) = st.vault.get(user_id).filter(|d| d.exp() > now_secs()) else {
        return created_key_error(&reference, "delegation_unavailable");
    };
    let Ok(key) = synco_e2ee::SymmetricKey::from_slice(&entry.key) else {
        return created_key_error(&reference, "created_key_failed");
    };
    let ctx = synco_e2ee::keys::thread_context(&reference);
    let delegation_id = delegation.delegation_id().to_owned();
    let signed = synco_e2ee::keys::sign_rt1_envelope_pq(
        rt.keys.csk(),
        key.as_bytes(),
        &ctx,
        1,
        &delegation_id,
        &mut synco_e2ee::OsRandom,
    );
    let sealed = delegation.seal_created_thread_entry(&reference, &key);
    match (signed, sealed) {
        (Ok(sig), Ok(ciphertext)) => {
            // Q21 : registre des salons créés ici (seuls réparables par `thread.envelope_reset`).
            if !st.created_threads.record(&reference, user_id, &delegation_id) {
                st.alert(now_secs(), "created_threads_full");
            }
            // Écriture du registre hors du verrou d'état (pas de `fsync` sous le verrou).
            let snapshot = st.created_threads.snapshot();
            drop(st);
            rt.save_created_threads(snapshot).await;
            pipe::CreatedKeyMsg {
                reference,
                envelope: Some(pipe::CreatedKeyEnvelope {
                    delegation_id,
                    commitment: sig.commitment,
                    signature: sig.signature,
                    ciphertext,
                }),
                error: None,
            }
        }
        _ => created_key_error(&reference, "created_key_failed"),
    }
}

/// `sign_message` (L15-rt, 12 §4.3, §10.7) : signature `csk` d'un message de salon `m3` écrit par le
/// worker en mode autonome. Le superviseur **reconstruit** les octets `synco-sig-v2|thread|…` avec
/// `senderId` = propriétaire de la conversation et `author` = `rt1:<délégation courante>` : le worker ne
/// fait jamais signer des octets de son choix (ni enveloppe `rt1`, ni défi, ni autre format).
///
/// Le contenu signé est **lié à l'action** (relecture I1) : le superviseur relit le message avec les clés
/// qu'il détient (clé du salon, `CK` de la conversation), et ne signe que si
///
/// - la déclaration `td` est signée par la clé d'identité **épinglée** du propriétaire ;
/// - le clair est l'enveloppe `{ salt, text }`, le sel est `HKDF(CK, session|planId|n)` et
///   `textCommit(sel, texte)` est celui de la déclaration ;
/// - la cible concorde : `target.threadId` = salon signé (sauf salon venu par `argsRefs`), `message.send`
///   en révision 0, `message.edit` en révision ≥ 1 ;
/// - le texte porte au plus [`synco_e2ee::message::MAX_MENTIONS`] jetons `<@:id>` (relecture M5 : ce sont
///   les seules `references` que le relais laissera passer pour ce message, [`message_write_gate`]) ;
/// - `(planId, n, rev)` n'a jamais été signé (une seule signature par action et révision).
///
/// Refus :
///
/// - `autonomy_required` : pas de délégation valide de mandat v2 `auto` (ou `autonomy.allowed` faux) ;
/// - `delegation_changed` : la délégation de l'AAD n'est plus la courante (échec fermé, comme `created_key`) ;
/// - `sign_refused` : forme, salon absent de la délégation, déclaration d'un autre propriétaire ou d'une
///   autre org, signature de l'utilisateur fausse, contenu, cible, révision ou mentions non conformes ;
/// - `sign_duplicate` : `(planId, n, rev)` déjà signé ;
/// - `sign_limit` : plus de [`pipe::MAX_SIGNED_MESSAGES_PER_WORKER`] signatures pour ce worker.
pub(crate) async fn sign_message(
    rt: &Arc<Runtime>,
    session: &str,
    user_id: &str,
    req: &pipe::SignMessageReq,
) -> pipe::MessageSignatureMsg {
    let refuse =
        |code: &str| pipe::MessageSignatureMsg { id: req.id.clone(), signature: None, error: Some(code.to_owned()) };
    let mut st = rt.state.lock().await;
    let allowed = rt.config.autonomy.allowed;
    let Some(delegation) = st.vault.get(user_id).filter(|d| d.exp() > now_secs()) else {
        return refuse("autonomy_required");
    };
    if delegation.effective_mode(allowed) != synco_e2ee::delegation::MandateMode::Auto {
        return refuse("autonomy_required");
    }
    if delegation.delegation_id() != req.delegation_id {
        return refuse("delegation_changed");
    }
    // `delegation_id` = délégation du coffre (vérifiée ci-dessus) : identifiant sûr dans les octets signés.
    let author = format!("{}{}", synco_e2ee::message::RT1_AUTHOR_PREFIX, req.delegation_id);
    let org = st.org_id.clone().unwrap_or_default();
    let owner_key =
        st.pins.get(user_id).and_then(|p| synco_e2ee::identity_key::IdentitySignKey::from_jwk(&p.sign_key).ok());
    let Ok(mentions) = check_message_content(&MessageToSign {
        req,
        session,
        user_id,
        org_id: &org,
        author: &author,
        owner_key: owner_key.as_ref(),
        thread_keys: &delegation.thread_keys(&req.thread_id),
        ck: delegation.conv_key(session),
    }) else {
        return refuse("sign_refused");
    };
    let plan = synco_e2ee::message::parse_td(&req.td).map(|t| (t.declaration.plan_id, t.declaration.n));
    let Some((plan_id, n)) = plan else { return refuse("sign_refused") };
    let Some(WorkerState::Running(w)) = st.convs.get_mut(session).map(|c| &mut c.worker) else {
        return refuse("sign_refused");
    };
    if w.signed_messages >= pipe::MAX_SIGNED_MESSAGES_PER_WORKER {
        return refuse("sign_limit");
    }
    w.signed_messages = w.signed_messages.saturating_add(1);
    if !st.signed_actions.insert(&plan_id, n, req.rev) {
        return refuse("sign_duplicate");
    }
    let bytes = synco_e2ee::message::thread_signed_v3(
        &req.thread_id,
        user_id,
        &req.client_msg_id,
        &author,
        &req.iv_b64,
        &req.ciphertext_b64,
        req.rev,
        Some(&req.td),
    );
    drop(st);
    // D44 : octets inchangés, ML-DSA-87 de la `csk` au domaine `synco-e5-rt-message`, hors du verrou
    // d'état (signature coûteuse). Le worker n'a pas encore la réponse : l'ordre est préservé.
    let Ok(signature) =
        rt.keys.csk().sign(bytes.as_bytes(), synco_e2ee::message::RT_MESSAGE_DOMAIN, &mut synco_e2ee::OsRandom)
    else {
        return refuse("sign_refused");
    };
    let signature = synco_e2ee::encoding::b64(&signature);
    if let Some(WorkerState::Running(w)) = rt.state.lock().await.convs.get_mut(session).map(|c| &mut c.worker) {
        w.signed_references.insert(signature.clone(), mentions);
    }
    pipe::MessageSignatureMsg { id: req.id.clone(), signature: Some(signature), error: None }
}

/// Ce que [`check_message_content`] relit d'une demande de signature.
struct MessageToSign<'a> {
    req: &'a pipe::SignMessageReq,
    session: &'a str,
    user_id: &'a str,
    org_id: &'a str,
    /// `rt1:<délégation courante>`.
    author: &'a str,
    /// Clé d'identité épinglée du propriétaire (`pins.rs`).
    owner_key: Option<&'a synco_e2ee::identity_key::IdentitySignKey>,
    /// Clés détenues du salon (toutes versions).
    thread_keys: &'a [&'a synco_e2ee::SymmetricKey],
    /// `CK` de la conversation.
    ck: Option<&'a synco_e2ee::SymmetricKey>,
}

/// Contrôles de contenu de `sign_message` (relecture I1, M5) ; rend les identifiants des jetons `<@:id>`
/// du texte déclaré (les seules `references` admises). `Err(())` au moindre écart.
fn check_message_content(m: &MessageToSign<'_>) -> Result<Vec<String>, ()> {
    use synco_e2ee::message::{
        DeclarationKind, MAX_MENTIONS, decrypt_thread_message, mention_ids, parse_td, parse_text_envelope, text_commit,
        text_salt, thread_aad_v3,
    };
    let req = m.req;
    let b64_ok = |s: &str| !s.is_empty() && synco_e2ee::encoding::from_b64(s).is_ok();
    let well_formed = synco_e2ee::encoding::is_valid_id(&req.thread_id)
        && synco_e2ee::encoding::is_valid_id(&req.client_msg_id)
        && b64_ok(&req.iv_b64)
        && b64_ok(&req.ciphertext_b64)
        && req.rev <= synco_e2ee::encoding::MAX_SAFE_INTEGER;
    // Salon délégué : une clé au moins (sinon rien à relire).
    if !well_formed || m.thread_keys.is_empty() {
        return Err(());
    }
    // 1. Déclaration de CE propriétaire dans CETTE org, signée par sa clé épinglée.
    let parsed = parse_td(&req.td).ok_or(())?;
    let d = &parsed.declaration;
    let signed = format!("synco-text-decl-v1|{}", parsed.canonical);
    // ECDSA (compte v4) ou ML-DSA-87 au domaine `synco-e5-text-decl` (compte v5, D29).
    let owner_signed = m.owner_key.is_some_and(|k| {
        k.verify(synco_e2ee::identity_key::IdentityFamily::TextDecl, signed.as_bytes(), &parsed.signature)
    });
    if d.user_id != m.user_id || d.org_id != m.org_id || !owner_signed {
        return Err(());
    }
    // 2. Kind, révision et salon.
    let rev_ok = match d.kind {
        DeclarationKind::Send => req.rev == 0,
        DeclarationKind::Edit => req.rev >= 1,
    };
    let declared_thread = d.target.get("threadId").and_then(serde_json::Value::as_str);
    let thread_by_ref = d.args_refs.as_ref().is_some_and(|r| r.contains_key("threadId"));
    let thread_ok = match (d.kind, declared_thread) {
        (DeclarationKind::Send, Some(t)) => t == req.thread_id,
        (DeclarationKind::Send, None) => thread_by_ref,
        // Une modification vise un message (`messageId`) ; son salon est contrôlé par l'API (même `iv`).
        (DeclarationKind::Edit, _) => true,
    };
    if !rev_ok || !thread_ok {
        return Err(());
    }
    // 3. Contenu : enveloppe `{ salt, text }` sous la clé du salon, sel et empreinte de la déclaration.
    let aad = thread_aad_v3(&req.thread_id, m.user_id, &req.client_msg_id, m.author, req.rev);
    let plain = m
        .thread_keys
        .iter()
        .find_map(|k| decrypt_thread_message(k, &req.iv_b64, aad.as_bytes(), &req.ciphertext_b64))
        .map(zeroize::Zeroizing::new)
        .ok_or(())?;
    let (salt, text) = parse_text_envelope(&plain).ok_or(())?;
    let text = zeroize::Zeroizing::new(text);
    let expected = text_salt(m.ck.ok_or(())?, m.session, &d.plan_id, d.n).map_err(|_| ())?;
    // Ni le sel ni l'empreinte ne sont des secrets vis-à-vis du worker (il les a calculés) : comparaison ordinaire.
    if salt != *expected || text_commit(&salt, &text) != d.text_commit {
        return Err(());
    }
    // 4. Mentions (≤ 10) : les seules références admises pour ce message.
    let mentions = mention_ids(&text);
    if mentions.len() > MAX_MENTIONS {
        return Err(());
    }
    Ok(mentions)
}

/// Écriture d'un message par le canal (`POST /api/runtime/v1/e2ee/threads/:id/messages`,
/// `PATCH /api/runtime/v1/e2ee/messages/:id`), chemin comparé comme Express le route : requête retirée,
/// segments vides et `.` ignorés, casse ignorée.
#[must_use]
pub fn is_message_write(method: pipe::HttpMethod, path: &str) -> bool {
    let raw = path.split(['?', '#']).next().unwrap_or_default();
    let segments: Vec<String> =
        raw.split('/').filter(|s| !s.is_empty() && *s != ".").map(str::to_ascii_lowercase).collect();
    let s: Vec<&str> = segments.iter().map(String::as_str).collect();
    matches!(
        (method, s.as_slice()),
        (pipe::HttpMethod::Post, ["api", "runtime", "v1", "e2ee", "threads", _, "messages"])
            | (pipe::HttpMethod::Patch, ["api", "runtime", "v1", "e2ee", "messages", _])
    )
}

/// Relecture M5 : une écriture de message relayée doit porter un `iv` `m3` dont la signature `csk` a été
/// rendue à CE worker par [`sign_message`], et des `references` qui sont **exactement** les jetons
/// `<@:id>` du texte déclaré (`{ "type": "user", "id" }`, dans l'ordre ; absentes = aucune mention).
/// Sinon le relais refuse, sans appel à l'API : le worker ne peut ni notifier d'autres personnes que
/// celles que le texte mentionne, ni dépasser 10 destinataires.
#[must_use]
pub fn message_write_allowed(signed: &std::collections::HashMap<String, Vec<String>>, body: Option<&[u8]>) -> bool {
    use serde_json::Value;
    let Some(v) = body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) else { return false };
    // Signature = quatrième partie de l'`iv` `m3` (la forme complète est contrôlée par l'API) ; seule une
    // signature rendue par `sign_message` à ce worker est connue ici.
    let signature = v
        .get("iv")
        .and_then(Value::as_str)
        .and_then(|iv| iv.strip_prefix(synco_e2ee::message::M3_PREFIX))
        .and_then(|rest| rest.split('.').nth(3));
    let Some(expected) = signature.and_then(|sig| signed.get(sig)) else { return false };
    let user_ref = |r: &Value| {
        let o = r.as_object().filter(|o| o.len() == 2)?;
        (o.get("type")?.as_str()? == "user").then_some(())?;
        o.get("id")?.as_str().map(str::to_owned)
    };
    let refs: Option<Vec<String>> = match v.get("references") {
        None => Some(Vec::new()),
        Some(Value::Array(a)) => a.iter().map(user_ref).collect(),
        Some(_) => None,
    };
    refs.as_ref() == Some(expected)
}

/// Route de création d'un salon par le runtime (04 §4.3).
pub const CREATE_THREAD_PATH: &str = "/api/runtime/v1/e2ee/threads";
/// Salons créés en attente de leur clé, au plus, par worker.
const MAX_PENDING_CREATED_THREADS: usize = 64;

/// Renouvellement du bail relayé pour le worker (10 §4.2, 12 §11.2) : `Some(features)` pour une réponse 2xx à
/// `POST …/conversations/<session>/lease` (`features` absent ou corps illisible = tout refusé), `None` sinon.
/// Le chemin est comparé comme Express le route : requête retirée, barres obliques finales ignorées,
/// casse ignorée (`/LEASE/?x=1` atteint la même route).
fn renewed_lease(
    method: pipe::HttpMethod,
    path: &str,
    session: &str,
    status: u16,
    body: &[u8],
) -> Option<runtime_protocol::api::LeaseFeatures> {
    let bare = path.split(['?', '#']).next().unwrap_or_default().trim_end_matches('/').to_ascii_lowercase();
    let expected = format!("/api/runtime/v1/conversations/{session}/lease").to_ascii_lowercase();
    (method == pipe::HttpMethod::Post && (200..300).contains(&status) && bare == expected).then(|| {
        serde_json::from_slice::<runtime_protocol::api::LeaseResponse>(body).map(|l| l.features).unwrap_or_default()
    })
}

/// Un renouvellement qui ne rend pas `features.webAllowed = true` retire l'accès web, comme `feature.revoked`.
fn lease_withdraws_web(method: pipe::HttpMethod, path: &str, session: &str, status: u16, body: &[u8]) -> bool {
    renewed_lease(method, path, session, status, body).is_some_and(|f| !f.web_allowed)
}

/// Un renouvellement qui ne rend pas `features.subagentsAllowed = true` retire les sous-agents (PC146).
fn lease_withdraws_subagents(method: pipe::HttpMethod, path: &str, session: &str, status: u16, body: &[u8]) -> bool {
    renewed_lease(method, path, session, status, body).is_some_and(|f| !f.subagents_allowed)
}

async fn note_created_thread(rt: &Arc<Runtime>, session: &str, epoch: u64, body: &[u8]) {
    let id = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("id").and_then(serde_json::Value::as_str).map(str::to_owned))
        .filter(|id| runtime_protocol::ids::is_identifier(id));
    let Some(id) = id else { return };
    let mut st = rt.state.lock().await;
    if let Some(WorkerState::Running(w)) = st.convs.get_mut(session).map(|c| &mut c.worker)
        && w.epoch == epoch
        && w.created_threads.len() < MAX_PENDING_CREATED_THREADS
    {
        w.created_threads.insert(id);
    }
}

/// Annuaire des clés publiques des membres (04 §4.3), relu par `create_thread` avant de sceller.
pub const MEMBER_KEYS_PATH: &str = "/api/runtime/v1/e2ee/members/keys";
/// Code rendu au worker à la place de l'annuaire quand une clé a changé sans preuve (Q25).
pub const MEMBER_KEY_CHANGED: &str = "member_key_changed";
/// Vérifications de rotation (appels `sign-key`) au plus par réponse de l'annuaire.
pub const MAX_ROTATION_LOOKUPS: usize = 8;

/// Variante non canonique du chemin de l'annuaire (casse, `/` final, `//`, segment `.`) : Express
/// (ni strict, ni sensible à la casse) et la normalisation des URL l'enverraient au même annuaire,
/// sans passer par [`member_keys_gate`]. Refusée au relais (défense en profondeur, revue M1 ;
/// l'encodage `%` est déjà refusé par [`worker_path_allowed`]).
#[must_use]
pub fn member_keys_variant(path: &str) -> bool {
    let raw = path.split('?').next().unwrap_or_default();
    if raw == MEMBER_KEYS_PATH {
        return false;
    }
    let segments: Vec<String> =
        raw.split('/').filter(|s| !s.is_empty() && *s != ".").map(str::to_ascii_lowercase).collect();
    format!("/{}", segments.join("/")) == MEMBER_KEYS_PATH
}

/// Annuaire illisible (JSON invalide, `members` absent ou pas une liste) : refus fermé (502).
pub const MEMBER_KEYS_UNREADABLE: &str = "member_keys_unreadable";
/// Plafond d'épingles RSA atteint pour l'org : refus fermé.
pub const MEMBER_PINS_LIMIT: &str = "member_pins_limit";
/// Épingles RSA non enregistrées (ou runtime désappairé) : refus fermé.
pub const MEMBER_PINS_UNAVAILABLE: &str = "member_pins_unavailable";

/// Épinglage TOFU des clés RSA des membres (Q25, `member_pins`), appliqué par le superviseur à la
/// réponse 2xx de [`MEMBER_KEYS_PATH`] **avant** que le worker la voie. `Err(code)` : la réponse
/// entière est remplacée par une erreur (refus global, aucun scellement) — [`MEMBER_KEYS_UNREADABLE`]
/// (502), [`MEMBER_KEY_CHANGED`]
/// (une clé a changé sans chaîne d'identité valide), [`MEMBER_PINS_LIMIT`],
/// [`MEMBER_PINS_UNAVAILABLE`]. Un membre dont la clé est illisible ou hors bornes n'est pas
/// épinglé : le worker l'écarte lui-même (`skippedRecipients`).
///
/// Le verrou d'état n'est tenu que pour les comparaisons ; l'état est écrit **une fois** par étape,
/// hors du verrou (`Runtime::save_member_pins`), et l'écriture doit réussir avant que la réponse
/// soit rendue (sinon refus fermé).
pub async fn member_keys_gate(rt: &Arc<Runtime>, body: &[u8]) -> Result<(), &'static str> {
    use crate::member_pins::{MemberKey, SignHistory, Verdict, chain_vouches};
    // Revue M3 : un corps illisible n'est jamais transmis tel quel (échec fermé).
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else { return Err(MEMBER_KEYS_UNREADABLE) };
    let Some(members) = value.get("members").and_then(serde_json::Value::as_array) else {
        return Err(MEMBER_KEYS_UNREADABLE);
    };
    let listed: Vec<(String, MemberKey)> = members
        .iter()
        .filter_map(|m| {
            let id = m.get("userId")?.as_str().filter(|id| runtime_protocol::ids::is_identifier(id))?;
            Some((id.to_owned(), MemberKey::from_jwk(m.get("publicKey")?)?))
        })
        .collect();
    let now = now_secs();
    // (utilisateur, clé présentée, empreinte épinglée, clés de signature épinglées, liaison RSA)
    let (org, changed, full, owner_mismatch, snapshot) = {
        let mut st = rt.state.lock().await;
        let Some(org) = st.org_id.clone() else { return Err(MEMBER_PINS_UNAVAILABLE) };
        st.member_pins.sweep(now);
        let mut changed = Vec::new();
        let mut full = false;
        let mut owner_mismatch = false;
        for (user, key) in listed {
            // PC46 : pour un mandat v2 vérifié, `ownerRsaSpkiHex` est l'épingle de la clé RSA du
            // propriétaire et prime sur l'épingle TOFU ; une clé servie différente refuse la réponse
            // entière (aucune rotation par chaîne : seule une nouvelle délégation signée la change).
            if let Some(pin) = st.vault.owner_pin(&user, now) {
                if pin == key.fingerprint {
                    // L'épingle TOFU de la même identité ne doit pas vieillir (archive, éviction).
                    st.member_pins.touch(&org, &user, now);
                } else {
                    owner_mismatch = true;
                }
                continue;
            }
            match st.member_pins.check(&org, &user, &key, now) {
                Verdict::Pinned | Verdict::Trusted => {}
                Verdict::Full => full = true,
                Verdict::Changed => {
                    let from = st.member_pins.get(&org, &user).map(|p| p.fingerprint.clone()).unwrap_or_default();
                    let (sign, bound): (Vec<String>, Option<String>) = st
                        .pins
                        .get(&user)
                        .map(|p| (p.previous.iter().chain([&p.sign_key]).cloned().collect(), p.rsa_fingerprint.clone()))
                        .unwrap_or_default();
                    changed.push((user, key, from, sign, bound));
                }
            }
        }
        if full {
            st.alert(now, "member_pins_limit");
        }
        // PC28 : éviction d'une archive (TOFU rouvert pour cette identité) et 80 % du plafond.
        for code in st.member_pins.take_alerts(&org) {
            st.alert(now, code);
        }
        if owner_mismatch {
            st.alert(now, "member_rsa_key_changed");
        }
        (org, changed, full, owner_mismatch, st.member_pins.snapshot())
    };
    if !rt.save_member_pins(snapshot).await {
        return Err(MEMBER_PINS_UNAVAILABLE);
    }
    if owner_mismatch {
        return Err(MEMBER_KEY_CHANGED);
    }
    if full {
        return Err(MEMBER_PINS_LIMIT);
    }
    if changed.is_empty() {
        return Ok(());
    }
    // Rotation légitime : chaîne de transitions partant de la clé de signature épinglée (03 §4).
    // Seuls les utilisateurs qui ont délégué à ce runtime ont une telle épingle (et une route
    // `sign-key` qui répond) ; les autres ne peuvent être acceptés que par l'admin (dashboard).
    let mut refused = Vec::new();
    for (i, (user, key, from, sign, bound)) in changed.into_iter().enumerate() {
        let vouched = !sign.is_empty()
            && i < MAX_ROTATION_LOOKUPS
            && match rt.api.sign_key(&user).await {
                Ok(r) => {
                    let history = SignHistory { keys: &sign, bound_rsa: bound.as_deref() };
                    chain_vouches(&user, &history, &crate::pins::chain_from(&r.transitions), &from, &key)
                }
                Err(_) => false,
            };
        let mut st = rt.state.lock().await;
        // Désappairé ou réappairé pendant l'appel réseau : rien n'est installé.
        if st.org_id.as_deref() != Some(org.as_str()) {
            return Err(MEMBER_PINS_UNAVAILABLE);
        }
        if !(vouched && st.member_pins.rotate(&org, &user, &from, &key)) {
            refused.push((user, key, from));
        }
    }
    let snapshot = {
        let mut st = rt.state.lock().await;
        if st.org_id.as_deref() != Some(org.as_str()) {
            return Err(MEMBER_PINS_UNAVAILABLE);
        }
        for (user, key, from) in &refused {
            st.member_pins.refuse(&org, user, from, key, now);
        }
        if !refused.is_empty() {
            st.alert(now, "member_rsa_key_changed");
        }
        st.member_pins.snapshot()
    };
    let saved = rt.save_member_pins(snapshot).await;
    if !refused.is_empty() {
        return Err(MEMBER_KEY_CHANGED);
    }
    if saved { Ok(()) } else { Err(MEMBER_PINS_UNAVAILABLE) }
}

fn created_key_error(reference: &str, code: &str) -> pipe::CreatedKeyMsg {
    pipe::CreatedKeyMsg { reference: reference.to_owned(), envelope: None, error: Some(code.to_owned()) }
}

/// Conduite d'un worker jusqu'à sa fin.
#[allow(clippy::too_many_arguments, reason = "contexte d'une tâche de fond, assemblé une seule fois")]
async fn drive(
    rt: Arc<Runtime>,
    session: String,
    user_id: String,
    auth_id: String,
    spawned: crate::launcher::SpawnedWorker,
    init: pipe::Init,
    keys: Vec<KeyEntry>,
    tx: mpsc::Sender<ToWorker>,
    rx: mpsc::Receiver<ToWorker>,
    mut kill_rx: watch::Receiver<bool>,
) {
    let crate::launcher::SpawnedWorker { io, mut process } = spawned;
    let lease_epoch = init.lease_epoch;
    // Dashboard (L08) : uniquement des compteurs et des états de liste fermée, jamais de contenu.
    let run_id = rt.history.begin_run(&session, &user_id, init.llm.provider.as_str(), &init.llm.model, now_secs());
    let mono = Instant::now();
    let mut sampler = tokio::time::interval(SAMPLE_INTERVAL);
    let (mut rd, wr) = tokio::io::split(io);
    let writer_task = tokio::spawn(writer(wr, rx));
    let mut done = false;
    let started = handshake(&mut rd, &tx, init, keys).await;
    if started {
        let mut st = rt.state.lock().await;
        if let Some(WorkerState::Running(w)) = st.convs.get_mut(&session).map(|c| &mut c.worker) {
            w.started = true;
        }
    } else {
        tracing::warn!(code = "worker_handshake_failed", "le worker n'a pas démarré");
    }
    // `done` seul n'arrête pas la lecture : le worker doit encore fermer son pipe.
    if started {
        loop {
            tokio::select! {
                msg = read_incoming(&mut rd) => match msg {
                    Ok(Incoming::CreatedKey(frame)) => {
                        let resp = created_key(&rt, &session, &user_id, &frame).await;
                        tracing::info!(code = "worker_created_key", ok = resp.error.is_none(), "clé de salon créée par le worker");
                        let _ = tx.send(ToWorker::Json(SupervisorMsg::CreatedKey(resp))).await;
                    }
                    Ok(Incoming::Msg(WorkerMsg::Done(d))) => {
                        tracing::info!(code = "worker_done", reason = ?d.reason, "fin du worker");
                        rt.history.on_done(&run_id, done_reason(d.reason), now_secs());
                        done = true;
                    }
                    Ok(Incoming::Msg(m)) => {
                        if let Err(code) = on_worker_msg(&rt, &run_id, (&session, lease_epoch), &user_id, &auth_id, &tx, m).await {
                            // Incident de sécurité ou violation du protocole : le worker est tué.
                            tracing::error!(code, "worker tué (violation du protocole)");
                            rt.state.lock().await.alert(now_secs(), code);
                            break;
                        }
                    }
                    Err(pipe::PipeError::Closed) => break,
                    Err(e) => {
                        tracing::error!(code = %e, "worker tué (trame invalide)");
                        break;
                    }
                },
                _ = sampler.tick() => {
                    if let Some(u) = process.usage() {
                        let ms = u64::try_from(mono.elapsed().as_millis()).unwrap_or(u64::MAX);
                        rt.history.on_sample(&run_id, u, now_secs(), ms);
                    }
                }
                changed = kill_rx.changed() => {
                    if changed.is_err() || *kill_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }
    // Dernier relevé du cgroup, avant que le process ne disparaisse.
    if let Some(u) = process.usage() {
        let ms = u64::try_from(mono.elapsed().as_millis()).unwrap_or(u64::MAX);
        rt.history.on_sample(&run_id, u, now_secs(), ms);
    }
    // Fin : laisser le worker partir s'il a annoncé `done`, sinon le tuer.
    if !done {
        process.kill();
    }
    let exit = match tokio::time::timeout(Duration::from_secs(5), process.wait()).await {
        Ok(e) => e,
        Err(_) => {
            process.kill();
            process.wait().await
        }
    };
    writer_task.abort();
    // 08 §5.1 règle 4 : aucun enfant ne survit à son parent (fin, plantage, perte du bail, arrêt).
    crate::children::parent_gone(&rt, &session, lease_epoch).await;
    let clean = done && exit.is_clean();
    rt.history.end_run(&run_id, exit, !clean && !rt.is_shutting_down(), now_secs());
    {
        let mut st = rt.state.lock().await;
        if let Some(conv) = st.convs.get_mut(&session)
            && matches!(&conv.worker, WorkerState::Running(w) if w.epoch == lease_epoch)
        {
            conv.worker = WorkerState::None;
            conv.snapshots.clear();
        }
    }
    if !clean && !rt.is_shutting_down() {
        tracing::warn!(code = "worker_crashed", exit = ?exit, "worker arrêté sans fin normale");
        rt.record_crash(&session, &user_id, &auth_id).await;
    }
    rt.wake.notify_one();
}

/// `init` → `ready` (≤ 10 s) → clés → `start`.
pub(crate) async fn handshake(
    rd: &mut ReadHalf<Box<dyn WorkerIo>>,
    tx: &mpsc::Sender<ToWorker>,
    init: pipe::Init,
    keys: Vec<KeyEntry>,
) -> bool {
    if tx.send(ToWorker::Json(SupervisorMsg::Init(Box::new(init)))).await.is_err() {
        return false;
    }
    match tokio::time::timeout(READY_TIMEOUT, read_msg(rd)).await {
        Ok(Ok(WorkerMsg::Ready(_))) => {}
        _ => return false,
    }
    let Ok(frames) = KeyFrame::split(KeyOp::Add, keys) else { return false };
    for f in frames {
        if tx.send(ToWorker::Keys(f)).await.is_err() {
            return false;
        }
    }
    tx.send(ToWorker::Json(SupervisorMsg::Start(Empty {}))).await.is_ok()
}

async fn on_worker_msg(
    rt: &Arc<Runtime>,
    run_id: &str,
    (session, epoch): (&str, u64),
    user_id: &str,
    auth_id: &str,
    tx: &mpsc::Sender<ToWorker>,
    msg: WorkerMsg,
) -> Result<(), &'static str> {
    match msg {
        WorkerMsg::Event(e) => {
            let pos = check_worker_event(&e.event).map_err(|_| "worker_bad_event")?;
            let frame: Arc<str> = Arc::from(e.event.to_string());
            if frame.len() > runtime_protocol::client::MAX_RUNTIME_FRAME_BYTES {
                return Err("worker_event_too_large");
            }
            let mut st = rt.state.lock().await;
            let Some(conv) = st.convs.get_mut(session) else { return Ok(()) };
            let WorkerState::Running(w) = &mut conv.worker else { return Ok(()) };
            if pos.epoch != w.epoch || pos.seq <= w.last_seq {
                return Err("worker_event_out_of_order");
            }
            w.last_seq = pos.seq;
            conv.buffer.push(pos.epoch, pos.seq, Arc::clone(&frame));
            Runtime::broadcast(conv, &frame);
        }
        WorkerMsg::Snapshot(s) => {
            check_worker_event(&s.event).map_err(|_| "worker_bad_event")?;
            let mut st = rt.state.lock().await;
            let Some(conv) = st.convs.get_mut(session) else { return Ok(()) };
            if let Some(client) = conv.snapshots.remove(&s.request_id) {
                let mut frame: Arc<str> = Arc::from(s.event.to_string());
                // 05 §2 : un `snapshot` de plus de 1 Mio est remplacé par `ready { mode: "reload" }`.
                if frame.len() > runtime_protocol::client::MAX_RUNTIME_FRAME_BYTES {
                    let (epoch, last_seq) = match &conv.worker {
                        WorkerState::Running(w) => (w.epoch, w.last_seq),
                        _ => (0, 0),
                    };
                    let ready = runtime_protocol::client::Ready {
                        status: conv.status.clone(),
                        rev: 0,
                        epoch,
                        last_seq,
                        mode: runtime_protocol::client::ReadyMode::Reload,
                    };
                    frame = Arc::from(ready.to_frame());
                }
                if let Some(c) = conv.clients.iter().find(|c| c.id == client) {
                    let _ = c.tx.try_send(crate::state::ClientOut::Text(frame));
                }
            }
        }
        WorkerMsg::Status(s) => {
            rt.history.on_status(run_id, &s.status, s.reason.as_deref(), now_secs());
            crate::children::on_parent_status(rt, session, &s.status);
            let mut st = rt.state.lock().await;
            if let Some(conv) = st.convs.get_mut(session)
                && s.status.len() <= 32
                && runtime_protocol::ids::is_identifier(&s.status)
            {
                conv.status = s.status;
            }
        }
        WorkerMsg::NeedKey(n) => {
            let kind = KeyKind::parse(&n.kind)
                .filter(|k| matches!(k, KeyKind::Thread | KeyKind::Space))
                .ok_or("worker_bad_need_key")?;
            let st = rt.state.lock().await;
            // Version ancienne demandée (14 §7) : dérivée par la chaîne depuis la clé de la délégation du
            // propriétaire ; hors d'ici, le comportement ordinaire (renvoyer ce qui est détenu).
            if let Some(v) = n.version
                && st
                    .vault
                    .highest_version(user_id, kind, &n.reference, now_secs())
                    .is_some_and(|top| u64::from(v) < top)
            {
                drop(st);
                spawn_chain_derivation(rt, user_id, auth_id, tx, kind, n.reference, u64::from(v));
                return Ok(());
            }
            let ids: Vec<crate::vault::KeyId> = st
                .vault
                .get(user_id)
                .map(|d| d.key_ids().into_iter().filter(|k| k.kind == kind && k.reference == n.reference).collect())
                .unwrap_or_default();
            let entries = st.vault.org_keys(user_id, &ids, now_secs());
            drop(st);
            if !entries.is_empty() {
                for f in KeyFrame::split(KeyOp::Add, entries).unwrap_or_default() {
                    let _ = tx.send(ToWorker::Keys(f)).await;
                }
            }
        }
        WorkerMsg::SignedRequest(req) => relay(rt, session, user_id, auth_id, tx, req).await?,
        WorkerMsg::SignMessage(req) => {
            let resp = sign_message(rt, session, user_id, &req).await;
            tracing::info!(code = "worker_sign_message", ok = resp.error.is_none(), "message autonome signé");
            let _ = tx.send(ToWorker::Json(SupervisorMsg::MessageSignature(resp))).await;
        }
        WorkerMsg::InboxAck(a) => tracing::debug!(code = "inbox_ack", count = a.ids.len(), "éléments consommés"),
        WorkerMsg::Metrics(m) => {
            rt.history.on_metrics(run_id, &m, now_secs());
            let mut st = rt.state.lock().await;
            if let Some(WorkerState::Running(w)) = st.convs.get_mut(session).map(|c| &mut c.worker) {
                w.metrics = Some(*m);
            }
        }
        WorkerMsg::Log(l) => {
            if l.is_contentless() {
                let fields = serde_json::Value::Object(l.fields.into_iter().collect()).to_string();
                match l.level.as_str() {
                    "error" => tracing::error!(code = %l.code, fields = %fields, "worker"),
                    "warn" => tracing::warn!(code = %l.code, fields = %fields, "worker"),
                    "info" => tracing::info!(code = %l.code, fields = %fields, "worker"),
                    _ => tracing::debug!(code = %l.code, fields = %fields, "worker"),
                }
            } else {
                tracing::warn!(code = "worker_log_rejected", "journal du worker refusé (contenu possible)");
            }
        }
        WorkerMsg::Ready(_) => return Err("worker_unexpected_ready"),
        // Sous-agents (15 §2, 06 §4) : seul un parent lance ou arrête un enfant ; il n'émet jamais de `child_output`.
        WorkerMsg::ChildSpawn(m) => crate::children::on_spawn(rt, session, epoch, m),
        WorkerMsg::ChildCancel(c) => crate::children::cancel(rt, session, epoch, &c.child_id),
        WorkerMsg::ChildOutput(_) => return Err("worker_unexpected_child_output"),
        WorkerMsg::Done(_) => {}
    }
    Ok(())
}

/// Remonte la chaîne `skc1` (14 §5.1, §7) jusqu'à `target` : le superviseur lit les maillons par le canal
/// (même contrôles que les autres lectures : org de l'autorisation, accès actuel, clé dans la
/// délégation), les ouvre depuis la clé la plus récente de la délégation du propriétaire et remet les
/// versions dérivées au worker. Rien n'est écrit ni journalisé hors des codes.
fn spawn_chain_derivation(
    rt: &Arc<Runtime>,
    user_id: &str,
    auth_id: &str,
    tx: &mpsc::Sender<ToWorker>,
    kind: KeyKind,
    reference: String,
    target: u64,
) {
    let (rt, tx) = (Arc::clone(rt), tx.clone());
    let (user, auth) = (user_id.to_owned(), auth_id.to_owned());
    tokio::spawn(async move {
        let kind_name = if kind == KeyKind::Space { "space" } else { "thread" };
        let Some(top) = rt.state.lock().await.vault.highest_version(&user, kind, &reference, now_secs()) else {
            return;
        };
        let mut links: Vec<(u64, String)> = Vec::new();
        let mut from = top;
        for _ in 0..crate::vault::CHAIN_PAGES {
            let path = format!(
                "/api/runtime/v1/e2ee/key-chain/{kind_name}/{reference}?from={from}&limit={}",
                crate::vault::MAX_CHAIN_STEPS
            );
            let Ok(r) = rt.api.signed(Method::Get, &path, None, Some(&auth)).await else { return };
            if !(200..300).contains(&r.status) {
                return;
            }
            let (page, next) = parse_chain_page(&r.body);
            links.extend(page);
            match next {
                Some(n) if n > target => from = n,
                _ => break,
            }
        }
        let entries = rt.state.lock().await.vault.derive_chain(&user, kind, &reference, &links, target, now_secs());
        for f in KeyFrame::split(KeyOp::Add, entries).unwrap_or_default() {
            let _ = tx.send(ToWorker::Keys(f)).await;
        }
    });
}

/// `{ links: [{ version, chain }], next }` de `GET …/key-chain/…` : `(version, chain)` bien formés
/// seulement, au plus une page ; `next` = version suivante à demander.
fn parse_chain_page(body: &[u8]) -> (Vec<(u64, String)>, Option<u64>) {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else { return (vec![], None) };
    let links = v
        .get("links")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .take(100)
        .filter_map(|l| Some((l.get("version")?.as_u64()?, l.get("chain")?.as_str()?.to_owned())))
        .collect();
    (links, v.get("next").and_then(serde_json::Value::as_u64))
}

fn reply(tx: &mpsc::Sender<ToWorker>, resp: SignedResponse) {
    let _ = tx.try_send(ToWorker::Json(SupervisorMsg::SignedRequestResponse(resp)));
}

/// `signed_request` (06 §4) : liste fermée de chemins, débit borné, `x-synco-auth` = autorisation de
/// **cette** conversation (jamais choisie par le worker). Hors liste : incident, worker tué.
/// Corps en parties (`part`, `last`) réassemblé ici ; requêtes en vol bornées par worker et pour
/// tout le runtime (au-delà : `status = 0`, `relay_busy`, sans fermer le pipe) ; la réponse est
/// renvoyée en parties de ≤ 512 Kio.
async fn relay(
    rt: &Arc<Runtime>,
    session: &str,
    user_id: &str,
    auth_id: &str,
    tx: &mpsc::Sender<ToWorker>,
    req: SignedRequest,
) -> Result<(), &'static str> {
    if req.id.is_empty() || req.id.len() > 64 {
        return Err("worker_bad_request_id");
    }
    if member_keys_variant(&req.path) {
        reply(tx, SignedResponse::failure(&req.id, "relay_refused"));
        return Ok(());
    }
    let (req, body, permit, epoch) = {
        let mut st = rt.state.lock().await;
        let owner_delegation = st.vault.get(user_id).map(|d| d.delegation_id().to_owned());
        if !worker_path_allowed(&req.path, session, owner_delegation.as_deref()) {
            return Err("worker_path_forbidden");
        }
        let Some(WorkerState::Running(w)) = st.convs.get_mut(session).map(|c| &mut c.worker) else { return Ok(()) };
        // Réassemblage d'un corps en plusieurs parties.
        let (req, body) = if req.part == 0 && req.last {
            let body =
                if req.body.is_empty() { None } else { Some(from_b64(&req.body).map_err(|_| "worker_bad_body")?) };
            if body.as_ref().is_some_and(|b| b.len() > pipe::RELAY_CHUNK_BYTES) {
                return Err("worker_bad_body");
            }
            (req, body)
        } else {
            let id = req.id.clone();
            if req.part == 0 {
                if w.uploads.len() >= crate::state::RELAY_UPLOADS_PER_WORKER || w.uploads.contains_key(&id) {
                    reply(tx, SignedResponse::failure(&id, "relay_busy"));
                    return Ok(());
                }
                w.uploads.insert(id.clone(), (req.clone(), pipe::Reassembly::default()));
            }
            let Some((head, buf)) = w.uploads.get_mut(&id) else {
                reply(tx, SignedResponse::failure(&id, "relay_bad_part"));
                return Ok(());
            };
            let same = head.method == req.method && head.path == req.path && head.with_auth == req.with_auth;
            let pushed =
                if same { buf.push(req.part, &req.body, pipe::MAX_RELAY_REQUEST_BYTES) } else { Err("relay_bad_part") };
            if let Err(code) = pushed {
                w.uploads.remove(&id);
                reply(tx, SignedResponse::failure(&id, code));
                return Ok(());
            }
            if !req.last {
                return Ok(());
            }
            let Some((head, buf)) = w.uploads.remove(&id) else { return Ok(()) };
            let body = if buf.is_empty() { None } else { Some(buf.into_body()) };
            (head, body)
        };
        // Relecture M5 : références d'un message autonome = jetons de son texte déclaré, sinon refus.
        if is_message_write(req.method, &req.path) && !message_write_allowed(&w.signed_references, body.as_deref()) {
            reply(tx, SignedResponse::failure(&req.id, "relay_refused"));
            return Ok(());
        }
        if !w.requests.take(Instant::now()) {
            reply(
                tx,
                SignedResponse {
                    status: 429,
                    body: b64(br#"{"error":"rt_rate_limited"}"#),
                    ..SignedResponse::failure(&req.id, "relay_rate_limited")
                },
            );
            return Ok(());
        }
        let permits = Arc::clone(&w.in_flight)
            .try_acquire_owned()
            .ok()
            .zip(Arc::clone(&rt.relay_permits).try_acquire_owned().ok());
        let Some(permit) = permits else {
            reply(tx, SignedResponse::failure(&req.id, "relay_busy"));
            return Ok(());
        };
        (req, body, permit, w.epoch)
    };
    let auth = req.with_auth.then_some(auth_id.to_owned());
    let rt = Arc::clone(rt);
    let tx = tx.clone();
    let session = session.to_owned();
    let user_id = user_id.to_owned();
    tokio::spawn(async move {
        let _permit = permit;
        let result = rt.api.signed(Method::from(req.method), &req.path, body, auth.as_deref()).await;
        let parts = match result {
            Ok(r) => {
                // Bail renouvelé sans `webAllowed` : socket `web` fermé AVANT que le worker voie la réponse.
                if lease_withdraws_web(req.method, &req.path, &session, r.status, &r.body) {
                    rt.launcher.revoke_web(&user_id);
                }
                // Idem pour `subagentsAllowed` : plus aucun `child_spawn` de ce worker (PC146).
                if lease_withdraws_subagents(req.method, &req.path, &session, r.status, &r.body) {
                    crate::children::revoke_subagents(&rt, &session, epoch);
                }
                // Salon créé par CE worker (réponse 2xx de l'API, id lu dans la réponse) : seule
                // source admise pour `created_key`. Noté AVANT que le worker voie la réponse.
                if req.method == pipe::HttpMethod::Post
                    && req.path == CREATE_THREAD_PATH
                    && (200..300).contains(&r.status)
                {
                    note_created_thread(&rt, &session, epoch, &r.body).await;
                }
                // Q25 : annuaire des clés des membres vérifié contre les épingles AVANT le worker.
                let member_keys = req.method == pipe::HttpMethod::Get
                    && req.path.split('?').next() == Some(MEMBER_KEYS_PATH)
                    && (200..300).contains(&r.status);
                if member_keys && let Err(code) = member_keys_gate(&rt, &r.body).await {
                    let headers = [("content-type".to_owned(), "application/json".to_owned())].into_iter().collect();
                    let body = serde_json::json!({ "error": code }).to_string();
                    let status = if code == MEMBER_KEYS_UNREADABLE { 502 } else { 409 };
                    for p in SignedResponse::split(&req.id, status, &headers, body.as_bytes()) {
                        if tx.send(ToWorker::Json(SupervisorMsg::SignedRequestResponse(p))).await.is_err() {
                            break;
                        }
                    }
                    return;
                }
                // `content-type` et `retry-after` (secondes entières) : les seuls en-têtes relayés.
                let headers: std::collections::BTreeMap<String, String> = r
                    .content_type
                    .map(|c| ("content-type".to_owned(), c))
                    .into_iter()
                    .chain(r.retry_after.map(|v| ("retry-after".to_owned(), v)))
                    .collect();
                SignedResponse::split(&req.id, r.status, &headers, &r.body)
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
            if tx.send(ToWorker::Json(SupervisorMsg::SignedRequestResponse(p))).await.is_err() {
                break;
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renouvellement_du_bail_sans_acces_web() {
        let p = "/api/runtime/v1/conversations/s1/lease";
        let post = pipe::HttpMethod::Post;
        let on = br#"{"leaseEpoch":2,"expiresAt":"x","features":{"webAllowed":true}}"#;
        let off = br#"{"leaseEpoch":2,"expiresAt":"x","features":{"webAllowed":false}}"#;
        let old = br#"{"leaseEpoch":2,"expiresAt":"x"}"#;
        assert!(!lease_withdraws_web(post, p, "s1", 200, on));
        assert!(lease_withdraws_web(post, p, "s1", 200, off));
        assert!(lease_withdraws_web(post, p, "s1", 200, old));
        assert!(lease_withdraws_web(post, p, "s1", 200, b"illisible"));
        // Échec du renouvellement, autre conversation, autre route, autre méthode : rien.
        assert!(!lease_withdraws_web(post, p, "s1", 409, off));
        assert!(!lease_withdraws_web(post, p, "s2", 200, off));
        assert!(!lease_withdraws_web(post, "/api/runtime/v1/conversations/s1/status", "s1", 200, off));
        assert!(!lease_withdraws_web(pipe::HttpMethod::Delete, p, "s1", 200, off));
        // Variantes routées par l'API vers le même bail : barre finale, requête, casse.
        for v in [
            "/api/runtime/v1/conversations/s1/lease/",
            "/api/runtime/v1/conversations/s1/lease?x=1",
            "/api/runtime/v1/conversations/s1/lease//?x=1",
            "/API/Runtime/V1/conversations/s1/LEASE",
        ] {
            assert!(lease_withdraws_web(post, v, "s1", 200, off), "{v}");
            assert!(!lease_withdraws_web(post, v, "s1", 200, on), "{v}");
        }
        assert!(!lease_withdraws_web(post, "/api/runtime/v1/conversations/s1/lease/x", "s1", 200, off));
    }

    #[test]
    fn renouvellement_du_bail_sans_sous_agents() {
        let p = "/api/runtime/v1/conversations/s1/lease";
        let post = pipe::HttpMethod::Post;
        let on = br#"{"leaseEpoch":2,"expiresAt":"x","features":{"webAllowed":false,"subagentsAllowed":true}}"#;
        let off = br#"{"leaseEpoch":2,"expiresAt":"x","features":{"webAllowed":true,"subagentsAllowed":false}}"#;
        let absent = br#"{"leaseEpoch":2,"expiresAt":"x","features":{"webAllowed":true}}"#;
        assert!(!lease_withdraws_subagents(post, p, "s1", 200, on));
        assert!(!lease_withdraws_web(post, p, "s1", 200, off));
        for body in [&off[..], &absent[..], br#"{"leaseEpoch":2,"expiresAt":"x"}"#, b"illisible"] {
            assert!(lease_withdraws_subagents(post, p, "s1", 200, body));
            assert!(lease_withdraws_subagents(post, "/API/runtime/v1/conversations/s1/lease/?x=1", "s1", 200, body));
            assert!(!lease_withdraws_subagents(post, p, "s1", 409, body));
            assert!(!lease_withdraws_subagents(post, p, "s2", 200, body));
            assert!(!lease_withdraws_subagents(pipe::HttpMethod::Get, p, "s1", 200, body));
        }
    }

    #[test]
    fn chemins_du_worker() {
        let s = "sess1";
        for ok in [
            "/api/runtime/v1/conversations/sess1",
            "/api/runtime/v1/conversations/sess1/transcript",
            "/api/runtime/v1/conversations/sess1/inbox?after=x",
            "/api/runtime/v1/conversations/sess1/tools/search/execute",
            "/api/runtime/v1/e2ee/threads",
            "/api/runtime/v1/tickets/llm",
            "/api/runtime/v1/delegations/d1/entries",
        ] {
            assert!(worker_path_allowed(ok, s, Some("d1")), "{ok}");
        }
        for bad in [
            "/api/runtime/v1/conversations/sess10",
            "/api/runtime/v1/conversations/autre/transcript",
            "/api/runtime/v1/conversations/sess1/../autre",
            "/api/runtime/v1/conversations?state=pending",
            "/api/runtime/v1/delegations",
            "/api/runtime/v1/delegations/d2/entries",
            "/api/runtime/v1/delegations/d1/status",
            "/api/runtime/v1/users/u1/sign-key",
            "/api/runtime/v1/register",
            "/api/runtime/v1/unpair",
            "/api/runtime/v1/e2ee/%2e%2e/x",
            "/api/orgs/o/ai/sessions",
            "https://ailleurs.example.com/api/runtime/v1/e2ee/threads",
        ] {
            assert!(!worker_path_allowed(bad, s, Some("d1")), "{bad}");
        }
        // Revue M1 : variantes de l'annuaire des clés (contrôle d'épinglage contourné sinon).
        assert!(!member_keys_variant(MEMBER_KEYS_PATH));
        assert!(!member_keys_variant("/api/runtime/v1/e2ee/members/keys?x=1"));
        assert!(!member_keys_variant("/api/runtime/v1/e2ee/threads"));
        for v in [
            "/api/runtime/v1/e2ee/members/keys/",
            "/api/runtime/v1/e2ee/Members/Keys",
            "/API/runtime/v1/e2ee/members/keys",
            "/api/runtime/v1/e2ee//members/keys",
            "/api/runtime/v1/e2ee/./members/keys",
            "/api/runtime/v1/e2ee/members/keys/.",
            "/api/runtime/v1/e2ee/members/keys/?x=1",
        ] {
            assert!(member_keys_variant(v), "{v}");
        }
        assert!(!worker_path_allowed("/api/runtime/v1/delegations/d1/entries", s, None));
    }
}
