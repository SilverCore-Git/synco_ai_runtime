//! Clés de salon versionnées côté worker (L21c ; docs/plan/14 §7) : lecture par `keyVersion`, version
//! plus récente que la délégation (`awaiting_key` avec version minimale), écritures sous la plus haute
//! version détenue, refus `key_rotation_required` / `key_rotated` rendus en `key_unavailable`. L'API et le
//! superviseur sont simulés (`common`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs,
    reason = "tests"
)]

mod common;

use common::*;
use runtime_protocol::pipe::{DoneReason, Init, KeyEntry, KeyKind, PlanInit, PlanMode, WorkerMsg};
use serde_json::{Value, json};
use synco_e2ee::message::{
    DeclarationKind, TextDeclaration, declaration_signed_bytes, format_td, target_digest, text_commit, text_salt,
};
use synco_e2ee::{OsRandom, SymmetricKey};
use zeroize::Zeroizing;

const M1: &str = "3c2b1a09-8f7e-4d6c-9b5a-493827161504";
const K1: [u8; 32] = THREAD_KEY;
const K2: [u8; 32] = [0xc2; 32];

fn auto_init() -> Init {
    let mut i = init(1);
    i.plan = Some(PlanInit { mode: PlanMode::Auto, concurrency: 2, confirmation_timeout_secs: 604_800 });
    i.delegation_id = Some(DELEGATION.into());
    i
}

/// `CK` et les versions données de la clé du salon.
fn keys(threads: &[(u32, [u8; 32])]) -> Vec<KeyEntry> {
    let mut v: Vec<KeyEntry> = default_keys(false).into_iter().filter(|e| e.kind == KeyKind::Conv).collect();
    for (version, k) in threads {
        v.push(KeyEntry {
            kind: KeyKind::Thread,
            reference: THREAD.into(),
            version: *version,
            key: Zeroizing::new(k.to_vec()),
        });
    }
    v
}

fn served(id: &str, text: &str, key: [u8; 32], key_version: Value) -> Value {
    let aad = format!("synco-msg-v2|{THREAD}|{MEMBER}|{id}");
    let ct = synco_e2ee::message::encrypt_thread_message_v3(&SymmetricKey::from_bytes(key), &aad, text, &mut OsRandom)
        .unwrap();
    json!({ "id": id, "threadId": THREAD, "senderId": MEMBER, "content": ct.ciphertext_b64,
        "iv": format!("m2.{}.{id}.c2ln", ct.iv_b64), "replyToId": null, "keyVersion": key_version,
        "createdAt": "2026-11-25T09:00:00.000Z" })
}

async fn read_with(api: &FakeApi, held: &[(u32, [u8; 32])]) -> (Vec<Value>, Vec<WorkerMsg>, DoneReason) {
    let llm = FakeLlm::start();
    api.deposit_message(M1, "Que dit le salon ?");
    llm.push(Script::ok(sse_tool("c1", "read_thread_messages", &json!({ "threadId": THREAD }), (1, 1))));
    llm.push(Script::ok(sse_text(&["Lu."], (1, 1))));
    let (peer, _t) = spawn_worker(api, &llm, auto_init(), keys(held));
    let done = peer.wait_done().await;
    (api.clear_messages(), peer.msgs(), done)
}

#[tokio::test]
async fn lecture_par_keyversion_sans_version_vaut_un() {
    let api = FakeApi::new();
    api.with(|st| {
        st.thread_messages.push(served("a1", "ancien sans version", K1, Value::Null));
        st.thread_messages.push(served("a2", "ancien version un", K1, json!(1)));
        st.thread_messages.push(served("a3", "récent version deux", K2, json!(2)));
    });
    let (msgs, _, done) = read_with(&api, &[(1, K1), (2, K2)]).await;
    assert_eq!(done, DoneReason::Idle);
    let text = msgs.iter().find(|m| m["role"] == "tool").unwrap()["toolResult"].to_string();
    for t in ["ancien sans version", "ancien version un", "récent version deux"] {
        assert!(text.contains(t), "{t} : {text}");
    }
}

#[tokio::test]
async fn message_d_une_version_non_detenue_reste_illisible_sans_cle_inventee() {
    let api = FakeApi::new();
    api.with(|st| {
        // Version 1 chiffrée sous K1, mais le worker ne détient que la version 2 : aucune clé n'est déduite.
        st.thread_messages.push(served("a1", "secret ancien", K1, json!(1)));
        st.thread_messages.push(served("a2", "version deux", K2, json!(2)));
    });
    let (msgs, sent, done) = read_with(&api, &[(2, K2)]).await;
    assert_eq!(done, DoneReason::Idle);
    let text = msgs.iter().find(|m| m["role"] == "tool").unwrap()["toolResult"].to_string();
    assert!(text.contains("version deux") && !text.contains("secret ancien"), "{text}");
    // La version manquante est demandée au superviseur (dérivation par la chaîne).
    assert!(
        sent.iter().any(|m| matches!(m, WorkerMsg::NeedKey(n) if n.kind == "thread" && n.version == Some(1) && n.reference == THREAD)),
        "need_key version 1"
    );
}

#[tokio::test]
async fn version_plus_recente_que_la_delegation_awaiting_key_avec_version_minimale() {
    let api = FakeApi::new();
    api.with(|st| st.thread_messages.push(served("a3", "version trois", [0xc3; 32], json!(3))));
    let (_, sent, done) = read_with(&api, &[(2, K2)]).await;
    assert_eq!(done, DoneReason::Awaiting);
    assert!(sent.iter().any(|m| matches!(m, WorkerMsg::NeedKey(n) if n.version.is_none())));
    api.with(|st| {
        assert_eq!(st.status, "awaiting_key");
        assert_eq!(st.awaiting_key.as_deref(), Some(&*format!("thread:{THREAD}@3")));
    });
}

fn td(plan_id: &str, target: &Value, text: &str) -> String {
    let salt = text_salt(&ck(), SID, plan_id, 1).unwrap();
    let d = TextDeclaration {
        org_id: ORG.into(),
        user_id: USER.into(),
        plan_id: plan_id.into(),
        n: 1,
        kind: DeclarationKind::Send,
        target: target.as_object().unwrap().clone(),
        args_refs: None,
        text_commit: text_commit(&salt, text),
    };
    let user = synco_e2ee::ec::EcSigningKey::from_scalar(&[0x44; 32]).unwrap();
    format_td(&d, &user.sign(declaration_signed_bytes(&d).unwrap().as_bytes())).unwrap()
}

async fn send_with(api: &FakeApi, held: &[(u32, [u8; 32])]) -> String {
    let llm = FakeLlm::start();
    api.deposit_message(M1, "Préviens le salon");
    let actions = [json!({ "n": 1, "kind": "message.send", "args": { "threadId": THREAD, "text": "Bonjour" } })];
    llm.push(Script::ok(sse_tool(
        "call_p",
        "propose_actions",
        &json!({ "summary": "M", "actions": actions }),
        (10, 3),
    )));
    let (peer, _t) = spawn_worker(api, &llm, auto_init(), keys(held));
    assert_eq!(peer.wait_done().await, DoneReason::Awaiting);
    let pid = api.with(|st| st.plans.keys().next().unwrap().clone());
    let target = json!({ "threadId": THREAD });
    assert!(target_digest("message.send", target.as_object().unwrap(), None).is_ok());
    api.decide_with(&pid, &[1], &[(1, td(&pid, &target, "Bonjour"))]);
    llm.push(Script::ok(sse_text(&["Fait."], (5, 2))));
    let (peer, _t) = spawn_worker(api, &llm, auto_init(), keys(held));
    peer.wait_done().await;
    pid
}

#[tokio::test]
async fn ecriture_sous_la_plus_haute_version_detenue() {
    let api = FakeApi::new();
    let pid = send_with(&api, &[(1, K1), (2, K2)]).await;
    api.with(|st| {
        assert_eq!(st.plans[&pid].status, "done");
        assert_eq!(st.message_posts[0]["keyVersion"], 2, "jamais une version retirée");
    });
}

#[tokio::test]
async fn rotation_exigee_ou_version_retiree_key_unavailable_sans_renouveler() {
    for code in ["key_rotation_required", "key_rotated"] {
        let api = FakeApi::new();
        api.with(|st| st.write_error = Some((409, code.to_owned())));
        let pid = send_with(&api, &[(1, K1)]).await;
        api.with(|st| {
            assert_eq!(st.message_posts.len(), 1, "une seule tentative, pas de rejeu ni de rotation par le runtime");
            assert_ne!(st.plans[&pid].status, "done", "{code}");
            assert!(st.thread_messages.is_empty(), "{code} : rien n'est écrit");
        });
    }
}
