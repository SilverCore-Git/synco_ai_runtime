//! Domaine `messages` dans le worker (L15-rt ; docs/plan/12 §4.2, §4.3, §10.7 ; 04 §4.3 ; catalogue L14 §5.1).
//!
//! - **Lectures W** `read_thread_messages`, `get_message` : messages chiffrés lus par le canal
//!   (`GET /e2ee/threads/:threadId/messages`, `GET /e2ee/messages/:messageId`) et déchiffrés avec la clé de
//!   salon **déléguée** ; un salon hors délégation → `awaiting_key` (03 §11). Jamais de MP (EX-13) ni de
//!   support (03 §2) : ces routes n'existent pas sur le canal.
//! - **Actions d'agent du mode autonome** `message.send`, `message.edit`, `thread.add_members`
//!   ([`execute_planned`]) : seulement quand l'exécutant conditionnel est le runtime (12 §4.2). Pour un
//!   message, le worker relit la déclaration du texte signée par l'utilisateur à la décision
//!   (`PlanView.actions[].textDeclaration`), recalcule le texte final, le sel HKDF sous `CK` et
//!   l'empreinte, et **abandonne** (`action_not_accepted`) si quoi que ce soit diffère ([`check_declaration`]) ;
//!   sinon il chiffre l'enveloppe `{ salt, text }`, joint `td` en septième partie de l'`iv` `m3` d'auteur
//!   `rt1:<délégation>` et fait signer le tout par la `csk` du superviseur (`sign_message`).
//!
//! Aucun texte n'est journalisé ; les textes lus sont du texte de tiers (`untrusted: message`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use runtime_protocol::pipe::{HttpMethod, NeedKeyMsg, SignMessageReq, WorkerMsg};
use serde_json::{Map, Value, json};
use synco_e2ee::encoding::hex;
use synco_e2ee::message::{
    self as m3, DeclarationKind, M3Iv, agent_message_text, encode_text_envelope, parse_m3_iv, parse_td,
    parse_text_envelope, text_commit, text_salt, thread_aad_v3,
};
use synco_e2ee::plan::{ActionKind, action_target};
use synco_e2ee::{OsRandom, SymmetricKey};

use super::{Outcome, ToolCtx, error};
use crate::api::{Api, PREFIX};

/// Noms des outils `client` de ce domaine que le worker sait exécuter (lectures W, §5.1).
pub const HANDLED: [&str; 2] = ["read_thread_messages", "get_message"];

/// Texte rendu au plus par message (`READ_TEXT_MAX` de l'app).
pub const READ_TEXT_MAX: usize = 4_000;
/// Taille du résultat au plus (`READ_RESULT_MAX_BYTES` de l'app).
pub const READ_RESULT_MAX_BYTES: usize = 64 * 1024;
/// Réponses rendues au plus par `get_message`.
pub const MAX_REPLIES: u64 = 50;

/// Exécute l'outil `name` s'il appartient à ce domaine, `None` sinon.
pub async fn run(ctx: &ToolCtx<'_>, name: &str, args: &Value) -> Option<Outcome> {
    match name {
        "read_thread_messages" => Some(read_thread(ctx, args).await),
        "get_message" => Some(get_message(ctx, args).await),
        _ => None,
    }
}

fn id_arg<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, Outcome> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if runtime_protocol::ids::is_identifier(s) => Ok(Some(s)),
        Some(_) => Err(error("invalid_arguments")),
    }
}

fn api_error(r: &crate::api::ApiResponse) -> Outcome {
    match r.code() {
        Some("lease_conflict") => Outcome::LeaseLost,
        Some(c) => error(c),
        None => error("tool_failed"),
    }
}

async fn read_thread(ctx: &ToolCtx<'_>, args: &Value) -> Outcome {
    let thread = match id_arg(args, "threadId") {
        Ok(Some(t)) => t.to_owned(),
        Ok(None) => return error("invalid_arguments"),
        Err(o) => return o,
    };
    let (before, after) = match (id_arg(args, "before"), id_arg(args, "after")) {
        (Ok(b), Ok(a)) => (b, a),
        _ => return error("invalid_arguments"),
    };
    if before.is_some() && after.is_some() {
        return error("invalid_arguments");
    }
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50).clamp(1, 100);
    if ctx.api.link().with_keys(|k| k.thread_latest(&thread)).is_none() {
        return Outcome::NeedKey { kind: "thread", reference: thread, min_version: None };
    }
    let mut path = format!("{PREFIX}/e2ee/threads/{thread}/messages?limit={limit}");
    if let Some(b) = before {
        path.push_str(&format!("&before={b}"));
    }
    if let Some(a) = after {
        path.push_str(&format!("&after={a}"));
    }
    let Ok(r) = ctx.api.call(HttpMethod::Get, &path, None).await else { return error("tool_failed") };
    if !r.ok() {
        return api_error(&r);
    }
    let list = r.body.get("messages").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    let keys = match resolve_keys(ctx, &thread, list.iter()).await {
        Ok(k) => k,
        Err(o) => return o,
    };
    let views: Vec<Value> = list.iter().map(|m| read_view(&keys, &thread, m)).collect();
    let (messages, truncated) = bound(views);
    Outcome::Done(json!({ "threadId": thread, "messages": messages, "truncated": truncated }))
}

async fn get_message(ctx: &ToolCtx<'_>, args: &Value) -> Outcome {
    let id = match id_arg(args, "messageId") {
        Ok(Some(t)) => t.to_owned(),
        Ok(None) => return error("invalid_arguments"),
        Err(o) => return o,
    };
    let path = format!("{PREFIX}/e2ee/messages/{id}?limit={MAX_REPLIES}");
    let Ok(r) = ctx.api.call(HttpMethod::Get, &path, None).await else { return error("tool_failed") };
    if !r.ok() {
        return api_error(&r);
    }
    let Some(msg) = r.body.get("message") else { return error("tool_failed") };
    let Some(thread) = msg.get("threadId").and_then(Value::as_str).filter(|t| runtime_protocol::ids::is_identifier(t))
    else {
        return error("tool_failed");
    };
    if ctx.api.link().with_keys(|k| k.thread_latest(thread)).is_none() {
        return Outcome::NeedKey { kind: "thread", reference: thread.to_owned(), min_version: None };
    }
    let reply_list = r.body.get("replies").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    let keys = match resolve_keys(ctx, thread, reply_list.iter().chain(std::iter::once(msg))).await {
        Ok(k) => k,
        Err(o) => return o,
    };
    let replies: Vec<Value> = reply_list.iter().map(|m| read_view(&keys, thread, m)).collect();
    let (replies, truncated) = bound(replies);
    Outcome::Done(json!({ "message": read_view(&keys, thread, msg), "replies": replies, "truncated": truncated }))
}

/// Attente, au plus 5 s (200 × 25 ms), des versions anciennes dérivées par le superviseur (chaîne `skc1`, 14 §7).
const CHAIN_POLLS: u32 = 200;
const CHAIN_POLL: Duration = Duration::from_millis(25);

/// Version de clé d'un message servi : `keyVersion` ; absente ou `null` = 1 (14 §6).
fn message_key_version(m: &Value) -> u32 {
    m.get("keyVersion").and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok()).filter(|v| *v >= 1).unwrap_or(1)
}

/// Clés du salon pour toutes les versions des messages lus (14 §7). Une version **plus récente** que la
/// plus haute détenue : [`Outcome::NeedKey`] avec `min_version` (la délégation n'a pas encore reçu la
/// nouvelle clé). Une version **ancienne** absente : demande au superviseur, qui la dérive de la
/// clé de la délégation du propriétaire par la chaîne ; sans réponse à temps, le message reste illisible.
async fn resolve_keys<'a>(
    ctx: &ToolCtx<'_>,
    thread: &str,
    messages: impl Iterator<Item = &'a Value>,
) -> Result<BTreeMap<u32, SymmetricKey>, Outcome> {
    let wanted: BTreeSet<u32> = messages.map(message_key_version).collect();
    let link = ctx.api.link();
    let mut keys = link.with_keys(|k| k.thread_versions(thread));
    let Some(highest) = keys.keys().next_back().copied() else {
        return Err(Outcome::NeedKey { kind: "thread", reference: thread.to_owned(), min_version: None });
    };
    if let Some(max) = wanted.iter().next_back().copied().filter(|v| *v > highest) {
        return Err(Outcome::NeedKey { kind: "thread", reference: thread.to_owned(), min_version: Some(max) });
    }
    let Some(lowest_missing) = wanted.iter().copied().find(|v| !keys.contains_key(v)) else { return Ok(keys) };
    if link
        .send(WorkerMsg::NeedKey(NeedKeyMsg {
            kind: "thread".to_owned(),
            reference: thread.to_owned(),
            version: Some(lowest_missing),
        }))
        .await
        .is_err()
    {
        return Ok(keys);
    }
    for _ in 0..CHAIN_POLLS {
        keys = link.with_keys(|k| k.thread_versions(thread));
        if wanted.iter().all(|v| keys.contains_key(v)) || link.is_closed() {
            break;
        }
        tokio::time::sleep(CHAIN_POLL).await;
    }
    Ok(keys)
}

/// Les plus récents gardés dans [`READ_RESULT_MAX_BYTES`] ; `truncated` si des messages sont retirés.
fn bound(views: Vec<Value>) -> (Vec<Value>, bool) {
    let total = views.len();
    let mut size = 2usize;
    let mut kept: Vec<Value> = Vec::new();
    for v in views.into_iter().rev() {
        let s = v.to_string().len().saturating_add(1);
        if size.saturating_add(s) > READ_RESULT_MAX_BYTES {
            break;
        }
        size = size.saturating_add(s);
        kept.push(v);
    }
    kept.reverse();
    let truncated = kept.len() < total;
    (kept, truncated)
}

/// `synco-msg-v2|threadId|senderId|clientMsgId[|rev:n]` (`messageAuth.ts`).
fn aad_v2(thread: &str, sender: &str, cmid: &str, rev: u64) -> String {
    if rev > 0 {
        format!("synco-msg-v2|{thread}|{sender}|{cmid}|rev:{rev}")
    } else {
        format!("synco-msg-v2|{thread}|{sender}|{cmid}")
    }
}

/// Clair d'un message servi par le canal (`m3`, `m2` ou ancien `iv`), et marque de l'agent lue dans
/// l'en-tête (non vérifiée : le worker n'a pas les clés de signature des membres).
fn decrypt_served(
    keys: &BTreeMap<u32, SymmetricKey>,
    thread: &str,
    m: &Value,
) -> Option<(String, Option<&'static str>)> {
    let key = keys.get(&message_key_version(m))?;
    let iv = m.get("iv").and_then(Value::as_str)?;
    let content = m.get("content").and_then(Value::as_str)?;
    let sender = m.get("senderId").and_then(Value::as_str).unwrap_or_default();
    if iv.starts_with(m3::M3_PREFIX) {
        let p = parse_m3_iv(iv).ok()?;
        let aad = thread_aad_v3(thread, sender, &p.client_msg_id, &p.author, p.rev);
        let plain = m3::decrypt_thread_message(key, &p.iv, aad.as_bytes(), content)?;
        if p.author == "ai" {
            return Some((plain, Some("ai")));
        }
        let text = match (&p.td, parse_text_envelope(&plain)) {
            (Some(_), Some((_, text))) => text,
            _ => plain,
        };
        return Some((text, Some("autonomous")));
    }
    if let Some(rest) = iv.strip_prefix("m2.") {
        let parts: Vec<&str> = rest.split('.').collect();
        let (ivb, cmid) = (parts.first()?, parts.get(1)?);
        let rev = match parts.get(3) {
            None => 0,
            Some(r) => r.parse::<u64>().ok().filter(|r| *r >= 1)?,
        };
        let aad = aad_v2(thread, sender, cmid, rev);
        return m3::decrypt_thread_message(key, ivb, aad.as_bytes(), content).map(|t| (t, None));
    }
    m3::decrypt_thread_message(key, iv, b"", content).map(|t| (t, None))
}

/// Vue d'un message pour le modèle (forme de `toReadView` de l'app) : sans clé, sans `iv` ni chiffré.
fn read_view(keys: &BTreeMap<u32, SymmetricKey>, thread: &str, m: &Value) -> Value {
    let (text, agent) = decrypt_served(keys, thread, m).unwrap_or_else(|| ("[message illisible]".to_owned(), None));
    let chars = text.chars().count();
    let shown: String = if chars > READ_TEXT_MAX { text.chars().take(READ_TEXT_MAX).collect() } else { text };
    let mut v = json!({
        "id": m.get("id").cloned().unwrap_or(Value::Null),
        "senderId": m.get("senderId").cloned().unwrap_or(Value::Null),
        "createdAt": m.get("createdAt").cloned().unwrap_or(Value::Null),
        "replyToId": m.get("replyToId").cloned().unwrap_or(Value::Null),
        "text": shown,
    });
    if chars > READ_TEXT_MAX {
        crate::json_set(&mut v, "cut", json!(true));
    }
    if let Some(a) = agent {
        crate::json_set(&mut v, "agent", json!(a));
    }
    v
}

// ---------------------------------------------------------------------------
// Exécutant conditionnel : faits lus avant la création du plan (12 §4.2)
// ---------------------------------------------------------------------------

/// `message.edit` : le message visé est-il écrit par l'agent autonome de **ce** utilisateur vers **ce**
/// runtime dans **cette** org ? En-tête `iv` `m3` d'auteur `rt1:` **et** `authoredByRuntime` de l'API
/// (même contrôle que `409 not_agent_message` du `PATCH`). Toute erreur : non (l'appareil exécute).
pub async fn runtime_authored(api: &Api, message_id: &str) -> bool {
    if !runtime_protocol::ids::is_identifier(message_id) {
        return false;
    }
    let Ok(r) = api.call(HttpMethod::Get, &format!("{PREFIX}/e2ee/messages/{message_id}?limit=0"), None).await else {
        return false;
    };
    let header_rt1 = r
        .body
        .get("message")
        .and_then(|m| m.get("iv"))
        .and_then(Value::as_str)
        .and_then(|iv| parse_m3_iv(iv).ok())
        .is_some_and(|p| m3::is_rt1_author(&p.author));
    r.ok() && header_rt1 && r.body.get("authoredByRuntime").and_then(Value::as_bool) == Some(true)
}

/// `messageId` des `message.edit` d'un plan proposé (arguments du modèle, avant validation).
#[must_use]
pub fn edit_targets(args: &Value) -> BTreeSet<String> {
    args.get("actions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|a| a.get("kind").and_then(Value::as_str) == Some("message.edit"))
        .filter_map(|a| a.get("args")?.get("messageId")?.as_str().map(str::to_owned))
        .take(synco_e2ee::plan::MAX_ACTIONS)
        .collect()
}

// ---------------------------------------------------------------------------
// Actions d'agent du mode autonome (12 §4.2, §8.4 point 6, §10.7)
// ---------------------------------------------------------------------------

/// Contexte d'une action ciblée à exécuter.
#[derive(Debug)]
pub struct Planned<'a> {
    /// Client de l'API.
    pub api: &'a Api,
    /// Bail courant.
    pub lease_epoch: u64,
    /// Conversation.
    pub session_id: &'a str,
    /// Org de la conversation.
    pub org_id: &'a str,
    /// Propriétaire.
    pub user_id: &'a str,
    /// Délégation courante (auteur `rt1:`).
    pub delegation_id: Option<&'a str>,
    /// `CK` de la conversation.
    pub ck: &'a SymmetricKey,
    /// Plan.
    pub plan_id: &'a str,
    /// Action.
    pub n: u64,
    /// Action du plan **déchiffré**.
    pub action: &'a Map<String, Value>,
    /// `refs` résolues (sorties authentifiées, comparées à l'API).
    pub refs: Option<&'a Map<String, Value>>,
    /// `textDeclaration` servie pour `(planId, n)`.
    pub declaration: Option<&'a str>,
}

/// Issue d'une action ciblée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exec {
    /// Exécutée ; sortie à enregistrer.
    Done(Map<String, Value>),
    /// Échec (avant envoi : code d'abandon ; après : code de l'API).
    Failed(String),
    /// Issue inconnue (transport coupé après envoi).
    Unknown,
    /// Verrou refusé par l'API (`action_not_accepted`, `plan_*`).
    Blocked(String),
    /// Bail perdu.
    LeaseLost,
    /// `429` : réessayer (Retry-After éventuel).
    Limited(Option<u64>),
}

fn field<'a>(p: &'a Planned<'_>, name: &str) -> Option<&'a str> {
    p.action
        .get("args")
        .and_then(|a| a.get(name))
        .or_else(|| p.refs.and_then(|r| r.get(name)))
        .and_then(Value::as_str)
        .filter(|v| runtime_protocol::ids::is_identifier(v))
}

/// Texte final et sel d'une action de message dont la déclaration est **exactement** celle de cette
/// action (12 §10.7, étape 4 du déroulé) : org, utilisateur, plan, `n`, kind, cible et `argsRefs` du plan
/// déchiffré, empreinte du texte recalculée sous `CK`. `Err(action_not_accepted)` au moindre écart
/// (déclaration absente, illisible, d'une autre action ou d'un autre texte).
pub fn check_declaration(
    p: &Planned<'_>,
    kind: DeclarationKind,
) -> Result<(String, zeroize::Zeroizing<[u8; 32]>), &'static str> {
    const REFUSED: &str = "action_not_accepted";
    let td = p.declaration.ok_or(REFUSED)?;
    let d = parse_td(td).ok_or(REFUSED)?.declaration;
    let (plan_kind, target, refs) = action_target(p.action).ok_or(REFUSED)?;
    let same_kind = match kind {
        DeclarationKind::Send => plan_kind == ActionKind::MessageSend,
        DeclarationKind::Edit => plan_kind == ActionKind::MessageEdit,
    };
    let ok = same_kind
        && d.kind == kind
        && d.org_id == p.org_id
        && d.user_id == p.user_id
        && d.plan_id == p.plan_id
        && d.n == p.n
        && d.target == target
        && d.args_refs == refs;
    if !ok {
        return Err(REFUSED);
    }
    let args = p.action.get("args").and_then(Value::as_object).ok_or(REFUSED)?;
    let text = args.get("text").and_then(Value::as_str).ok_or(REFUSED)?;
    let mentions: Vec<&str> = args
        .get("mentionUserIds")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    // PC111 : un texte à caractères invisibles ou de contrôle n'est jamais écrit tel quel (l'app ne signe pas de
    // déclaration pour un tel texte) : abandon AVANT toute demande de signature, sans nettoyage. Code de la
    // liste fermée des abandons (12 §8.3).
    if m3::has_hidden_chars(text) {
        return Err(REFUSED);
    }
    let final_text = agent_message_text(text, &mentions).map_err(|_| REFUSED)?;
    let salt = text_salt(p.ck, p.session_id, p.plan_id, p.n).map_err(|_| REFUSED)?;
    // L'empreinte n'est pas secrète (l'API la voit) : comparaison ordinaire.
    if text_commit(&salt, &final_text) != d.text_commit {
        return Err(REFUSED);
    }
    Ok((final_text, salt))
}

/// Jetons `<@:id>` du texte final, en références `user` (notifications de mention) : **exactement** ceux
/// du texte, comme l'app (`extractReferenceTokens`) ; `None` au-delà de 10 destinataires (relecture M5 :
/// rien n'est tronqué en silence, l'action est abandonnée avant toute signature). Le superviseur refait
/// le même calcul sur le texte qu'il relit et le relais refuse toute autre liste.
fn user_references(text: &str) -> Option<Vec<Value>> {
    let ids = m3::mention_ids(text);
    (ids.len() <= m3::MAX_MENTIONS).then(|| ids.into_iter().map(|id| json!({ "type": "user", "id": id })).collect())
}

fn lock_fields(p: &Planned<'_>, body: &mut Value) -> Result<(), &'static str> {
    let (_, target, refs) = action_target(p.action).ok_or("action_not_accepted")?;
    crate::json_set(body, "plan", json!({ "planId": p.plan_id, "n": p.n }));
    crate::json_set(body, "target", Value::Object(target));
    if let Some(r) = refs {
        crate::json_set(body, "argsRefs", Value::Object(r));
    }
    if let Some(r) = p.refs.filter(|r| !r.is_empty()) {
        crate::json_set(body, "refs", Value::Object(r.clone()));
    }
    Ok(())
}

/// Exécute une action ciblée d'exécutant agent.
pub async fn execute_planned(p: &Planned<'_>) -> Exec {
    let kind = p.action.get("kind").and_then(Value::as_str).and_then(|k| ActionKind::parse(k).ok());
    match kind {
        Some(ActionKind::MessageSend) => send_or_edit(p, DeclarationKind::Send).await,
        Some(ActionKind::MessageEdit) => send_or_edit(p, DeclarationKind::Edit).await,
        Some(ActionKind::ThreadAddMembers) => add_members(p).await,
        _ => Exec::Failed("action_not_accepted".into()),
    }
}

fn answered(
    r: Result<crate::api::ApiResponse, crate::link::LinkError>,
    output: impl Fn(&Value) -> Option<Map<String, Value>>,
) -> Exec {
    if let Ok(r) = &r
        && (r.status == 429 || (r.status == 0 && r.relay_error.as_deref() == Some("relay_rate_limited")))
    {
        return Exec::Limited(r.retry_after);
    }
    let r = match super::sent(r) {
        super::Sent::Answered(r) => r,
        super::Sent::LocallyRefused => return Exec::Failed("tool_failed".into()),
        super::Sent::Unknown => return Exec::Unknown,
    };
    if r.ok() {
        return output(&r.body).map_or(Exec::Unknown, Exec::Done);
    }
    match r.code() {
        Some("lease_conflict") => Exec::LeaseLost,
        // 14 §7 : rotation exigée ou version retirée. Le runtime ne renouvelle jamais lui-même (D2 = A).
        Some("key_rotation_required" | "key_rotated") => Exec::Failed("key_unavailable".into()),
        Some(c @ ("action_not_accepted" | "plan_not_executing" | "plan_phase_mismatch" | "action_state_conflict")) => {
            Exec::Blocked(c.to_owned())
        }
        Some(c) => Exec::Failed(c.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(64).collect()),
        None => Exec::Failed("tool_failed".into()),
    }
}

/// UUID v4 (identifiant de message tiré par l'écrivain, comme `crypto.randomUUID()` de l'app).
fn random_uuid() -> Option<String> {
    use synco_e2ee::RandomSource as _;
    let mut b = [0u8; 16];
    OsRandom.fill(&mut b).ok()?;
    if let Some(x) = b.get_mut(6) {
        *x = (*x & 0x0f) | 0x40;
    }
    if let Some(x) = b.get_mut(8) {
        *x = (*x & 0x3f) | 0x80;
    }
    let h = hex(&b);
    Some(format!("{}-{}-{}-{}-{}", h.get(..8)?, h.get(8..12)?, h.get(12..16)?, h.get(16..20)?, h.get(20..)?))
}

fn ids_output(body: &Value, keys: &[&str]) -> Option<Map<String, Value>> {
    let mut out = Map::new();
    for k in keys {
        let v = body.get(*k)?.as_str().filter(|v| runtime_protocol::ids::is_identifier(v))?;
        out.insert((*k).to_owned(), json!(v));
    }
    Some(out)
}

async fn send_or_edit(p: &Planned<'_>, kind: DeclarationKind) -> Exec {
    // 1. Déclaration du texte : la même action, le même texte, sinon abandon (rien n'est envoyé).
    let (text, salt) = match check_declaration(p, kind) {
        Ok(x) => x,
        Err(code) => return Exec::Failed(code.into()),
    };
    let Some(td) = p.declaration else { return Exec::Failed("action_not_accepted".into()) };
    let Some(delegation) = p.delegation_id.filter(|d| m3::is_rt1_author(&format!("{}{d}", m3::RT1_AUTHOR_PREFIX)))
    else {
        return Exec::Failed("autonomy_required".into());
    };
    let author = format!("{}{delegation}", m3::RT1_AUTHOR_PREFIX);
    // 2. Cible : salon (envoi) ou message courant (révision : même `clientMsgId`, `rev` + 1).
    let (thread, client_msg_id, rev, message_id) = match kind {
        DeclarationKind::Send => {
            let Some(t) = field(p, "threadId") else { return Exec::Failed("action_not_accepted".into()) };
            let Some(cmid) = random_uuid() else { return Exec::Failed("tool_failed".into()) };
            (t.to_owned(), cmid, 0, None)
        }
        DeclarationKind::Edit => {
            let Some(mid) = field(p, "messageId") else { return Exec::Failed("action_not_accepted".into()) };
            let Ok(r) = p.api.call(HttpMethod::Get, &format!("{PREFIX}/e2ee/messages/{mid}?limit=0"), None).await
            else {
                return Exec::Failed("key_unavailable".into());
            };
            let msg = r.body.get("message").filter(|_| r.ok());
            let Some(thread) = msg.and_then(|m| m.get("threadId")).and_then(Value::as_str) else {
                return Exec::Failed("key_unavailable".into());
            };
            // Relecture M3 : un message qui n'est pas un `m3` d'auteur `rt1:` n'est pas un message de l'agent
            // autonome ; abandon AVANT toute demande de signature (l'API le refuserait, `not_agent_message`),
            // avec un code de la liste fermée des abandons.
            let current = msg
                .and_then(|m| m.get("iv"))
                .and_then(Value::as_str)
                .and_then(|iv| parse_m3_iv(iv).ok())
                .filter(|c| m3::is_rt1_author(&c.author));
            let Some(current) = current else { return Exec::Failed("action_not_accepted".into()) };
            (thread.to_owned(), current.client_msg_id, current.rev.saturating_add(1), Some(mid.to_owned()))
        }
    };
    // Relecture M5 : au plus 10 mentions, toutes celles du texte (sinon abandon, rien n'est signé).
    let Some(refs) = user_references(&text) else { return Exec::Failed("action_not_accepted".into()) };
    let Some((key_version, key)) = p.api.link().with_keys(|k| k.thread_latest(&thread)) else {
        // 12 §4.2 : entrée retirée de la délégation depuis la création du plan.
        return Exec::Failed("key_unavailable".into());
    };
    // 3. Enveloppe `{ salt, text }`, AAD `m3`, chiffrement sous la clé du salon.
    let Ok(plain) = encode_text_envelope(&hex(salt.as_ref()), &text) else { return Exec::Failed("tool_failed".into()) };
    let aad = thread_aad_v3(&thread, p.user_id, &client_msg_id, &author, rev);
    let Ok(ct) = m3::encrypt_thread_message_v3(&key, &aad, &plain, &mut OsRandom) else {
        return Exec::Failed("tool_failed".into());
    };
    // 4. Signature `csk` par le superviseur (octets reconstruits par lui, `td` compris).
    let req = SignMessageReq {
        id: String::new(),
        thread_id: thread.clone(),
        client_msg_id: client_msg_id.clone(),
        delegation_id: delegation.to_owned(),
        iv_b64: ct.iv_b64.clone(),
        ciphertext_b64: ct.ciphertext_b64.clone(),
        rev,
        td: td.to_owned(),
    };
    let signature = match p.api.link().sign_message(req).await {
        Ok(s) => match (s.signature, s.error.as_deref()) {
            (Some(sig), None) => sig,
            (_, Some("delegation_changed")) => return Exec::Failed("key_unavailable".into()),
            (_, Some("autonomy_required")) | (None, None) => return Exec::Failed("autonomy_required".into()),
            // `sign_refused`, `sign_duplicate`, `sign_limit` : le superviseur refuse ce contenu pour cette action.
            _ => return Exec::Failed("action_not_accepted".into()),
        },
        Err(_) => return Exec::Failed("autonomy_required".into()),
    };
    let iv = M3Iv { iv: ct.iv_b64, client_msg_id, author, signature, rev, td: Some(td.to_owned()) };
    let Ok(iv) = m3::format_m3_iv(&iv) else { return Exec::Failed("tool_failed".into()) };
    // 5. Route du canal, avec le verrou (plan, cible non résolue, argsRefs, refs).
    let mut body =
        json!({ "leaseEpoch": p.lease_epoch, "content": ct.ciphertext_b64, "iv": iv, "keyVersion": key_version });
    if !refs.is_empty() {
        crate::json_set(&mut body, "references", Value::Array(refs));
    }
    if let (DeclarationKind::Send, Some(reply)) = (kind, field(p, "replyTo")) {
        crate::json_set(&mut body, "replyToId", json!(reply));
    }
    if let Err(code) = lock_fields(p, &mut body) {
        return Exec::Failed(code.into());
    }
    let r = match &message_id {
        None => p.api.call(HttpMethod::Post, &format!("{PREFIX}/e2ee/threads/{thread}/messages"), Some(&body)).await,
        Some(mid) => p.api.call(HttpMethod::Patch, &format!("{PREFIX}/e2ee/messages/{mid}"), Some(&body)).await,
    };
    answered(r, |b| ids_output(b, &["id", "threadId"]))
}

async fn add_members(p: &Planned<'_>) -> Exec {
    let Some(thread) = field(p, "threadId") else { return Exec::Failed("action_not_accepted".into()) };
    let users: Vec<&str> = p
        .action
        .get("args")
        .and_then(|a| a.get("userIds"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if users.is_empty() {
        return Exec::Failed("action_not_accepted".into());
    }
    let Some((key_version, key)) = p.api.link().with_keys(|k| k.thread_latest(thread)) else {
        return Exec::Failed("key_unavailable".into());
    };
    // Annuaire de l'org, déjà comparé aux épingles par le superviseur (06 §4.3).
    let Ok(dir) = p.api.call(HttpMethod::Get, &format!("{PREFIX}/e2ee/members/keys"), None).await else {
        return Exec::Failed("key_unavailable".into());
    };
    if !dir.ok() {
        return Exec::Failed("key_unavailable".into());
    }
    let list = dir.body.get("members").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    let mut members = Vec::new();
    for u in &users {
        let public = list
            .iter()
            .find(|m| m.get("userId").and_then(Value::as_str) == Some(u))
            .and_then(|m| super::threads::member_key_from_jwk(m.get("publicKey")?));
        // Membre sans clé exploitable : rien n'est écrit (12 §4.2 `member_without_key`, abandon sans envoi).
        // Scellé `pq1` lié à la clé du salon et à sa version pour un membre v5 (D5).
        let seal_ctx = synco_e2ee::keys::thread_context(thread);
        let Some(sealed) =
            public.and_then(|k| super::threads::seal_for_member(&k, &key, &seal_ctx, u64::from(key_version)))
        else {
            return Exec::Failed("key_unavailable".into());
        };
        members.push(json!({ "userId": u, "encryptedKey": sealed }));
    }
    let mut body = json!({ "leaseEpoch": p.lease_epoch, "members": members, "keyVersion": key_version });
    if let Err(code) = lock_fields(p, &mut body) {
        return Exec::Failed(code.into());
    }
    let r = p.api.call(HttpMethod::Post, &format!("{PREFIX}/e2ee/threads/{thread}/members"), Some(&body)).await;
    answered(r, |b| ids_output(b, &["threadId"]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_des_mentions() {
        let r = user_references("Bonjour <@:u1> et <@:u2> <@:u1> <@:a b> <@:");
        assert_eq!(r, Some(vec![json!({ "type": "user", "id": "u1" }), json!({ "type": "user", "id": "u2" })]));
        let ten: String = (0..10).map(|i| format!("<@:u{i}> ")).collect();
        assert_eq!(user_references(&ten).map(|r| r.len()), Some(10));
        // Onze destinataires : refus, jamais une liste tronquée.
        assert_eq!(user_references(&format!("{ten}<@:u10>")), None);
    }

    #[test]
    fn resultat_borne() {
        let big = json!({ "text": "x".repeat(40_000) });
        let (kept, truncated) = bound(vec![big.clone(), big.clone(), big]);
        assert_eq!(kept.len(), 1);
        assert!(truncated);
    }
}
