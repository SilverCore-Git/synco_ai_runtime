//! Messages écrits par le runtime en mode autonome (L15-rt ; docs/plan/12 §4.2, §4.3, §8.4 point 6, §10.7) :
//! exécutant conditionnel, condensats de cible, contrôle de la déclaration du texte **avant** tout envoi,
//! `m3` à sept parties signé par la `csk`, enveloppe `{ salt, text }`, `thread.add_members`. API et
//! superviseur simulés (`common`), verrou de cible rejoué par l'API simulée.
//!
//! `L15RT_WRITE_FIXTURES=1 cargo test -p synco-ai-runtime-worker --test autonomous_messages` régénère
//! `tests/fixtures/message-from-worker.json`, relu par `tests/ts/read-from-worker.ts` (code réel de synco_app).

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
use runtime_protocol::pipe::{DoneReason, Init, PlanInit, PlanMode};
use serde_json::{Map, Value, json};
use synco_e2ee::delegation::{MandateMode, sign_mandate_v2, wrap_hash};
use synco_e2ee::ec::EcSigningKey;
use synco_e2ee::encoding::{b64u, from_b64, hex};
use synco_e2ee::message::{
    DeclarationKind, TextDeclaration, declaration_signed_bytes, format_td, parse_m3_iv, parse_text_envelope,
    target_digest, text_commit, text_salt, thread_aad_v3, thread_signed_v3,
};
use synco_e2ee::runtime_cert::{RuntimeCertificate, RuntimePublicKeys, UrlPolicy};
use synco_e2ee::{OsRandom, SymmetricKey};

const M1: &str = "3c2b1a09-8f7e-4d6c-9b5a-493827161504";

fn user_key() -> EcSigningKey {
    EcSigningKey::from_scalar(&[0x44; 32]).unwrap()
}

fn auto_init() -> Init {
    let mut i = init(1);
    i.plan = Some(PlanInit { mode: PlanMode::Auto, concurrency: 2, confirmation_timeout_secs: 604_800 });
    i.delegation_id = Some(DELEGATION.into());
    i
}

fn args(actions: &[Value]) -> Value {
    json!({ "summary": "Messages", "actions": actions })
}

async fn propose(api: &FakeApi, llm: &FakeLlm, args: &Value, ini: Init) -> String {
    api.deposit_message(M1, "Préviens le salon");
    llm.push(Script::ok(sse_tool("call_p", "propose_actions", args, (10, 3))));
    let (peer, _t) = spawn_worker(api, llm, ini, default_keys(true));
    assert_eq!(peer.wait_done().await, DoneReason::Awaiting);
    api.with(|st| st.plans.keys().next().unwrap().clone())
}

async fn resume(api: &FakeApi, llm: &FakeLlm, ini: Init) -> DoneReason {
    llm.push(Script::ok(sse_text(&["Fait."], (5, 2))));
    let (peer, _t) = spawn_worker(api, llm, ini, default_keys(true));
    peer.wait_done().await
}

/// Déclaration signée par l'utilisateur à la décision (ce que fait l'app, `buildTextDeclarationFor`).
fn declaration(plan_id: &str, n: u64, kind: DeclarationKind, target: Value, refs: Option<Value>, text: &str) -> String {
    let salt = text_salt(&ck(), SID, plan_id, n).unwrap();
    let d = TextDeclaration {
        org_id: ORG.into(),
        user_id: USER.into(),
        plan_id: plan_id.into(),
        n,
        kind,
        target: target.as_object().unwrap().clone(),
        args_refs: refs.map(|r| r.as_object().unwrap().clone()),
        text_commit: text_commit(&salt, text),
    };
    let sig = user_key().sign(declaration_signed_bytes(&d).unwrap().as_bytes());
    format_td(&d, &sig).unwrap()
}

fn digest_of(api: &FakeApi, pid: &str, n: u64) -> Option<String> {
    api.with(|st| st.plans[pid].digests.get(&n).cloned())
}

/// Vérifie un message écrit par le worker comme le ferait un lecteur : `m3` `rt1:` à sept parties,
/// signature `csk` sur les octets reconstruits, enveloppe `{ salt, text }` sous la clé du salon.
fn check_written(m: &Value, td: &str, expected_text: &str, expected_rev: u64) -> String {
    let p = parse_m3_iv(m["iv"].as_str().unwrap()).unwrap();
    assert_eq!(p.author, format!("rt1:{DELEGATION}"));
    assert_eq!(p.td.as_deref(), Some(td), "septième partie = déclaration rangée, octet pour octet");
    assert_eq!(p.rev, expected_rev);
    let content = m["content"].as_str().unwrap();
    let signed = thread_signed_v3(THREAD, USER, &p.client_msg_id, &p.author, &p.iv, content, p.rev, p.td.as_deref());
    let csk = TestDelegation::new().csk.public_key().unwrap();
    assert!(csk.verify(signed.as_bytes(), &from_b64(&p.signature).unwrap()), "signature csk");
    let aad = thread_aad_v3(THREAD, USER, &p.client_msg_id, &p.author, p.rev);
    let key = SymmetricKey::from_bytes(THREAD_KEY);
    let plain = synco_e2ee::message::decrypt_thread_message(&key, &p.iv, aad.as_bytes(), content).unwrap();
    let (_, text) = parse_text_envelope(&plain).expect("enveloppe { salt, text }");
    assert_eq!(text, expected_text);
    p.client_msg_id
}

#[tokio::test]
async fn message_send_autonome_signe_par_la_csk_avec_la_declaration() {
    let api = FakeApi::new();
    let llm = FakeLlm::start();
    let actions = [
        json!({ "n": 1, "kind": "message.send", "args": { "threadId": THREAD, "text": "Bonjour", "mentionUserIds": [MEMBER] } }),
    ];
    let pid = propose(&api, &llm, &args(&actions), auto_init()).await;
    api.with(|st| assert_eq!(st.plan_posts[0]["plan"]["actions"][0]["executor"], "agent"));
    // 12 §8.4 point 6 : `serverDigests[1]` = condensat de la cible.
    let target = json!({ "threadId": THREAD });
    let want = target_digest("message.send", target.as_object().unwrap(), None).unwrap();
    assert_eq!(digest_of(&api, &pid, 1), Some(want));
    let final_text = format!("Bonjour <@:{MEMBER}>");
    let td = declaration(&pid, 1, DeclarationKind::Send, target, None, &final_text);
    api.decide_with(&pid, &[1], &[(1, td.clone())]);
    assert_eq!(resume(&api, &llm, auto_init()).await, DoneReason::Idle);
    let (msg, post) = api.with(|st| {
        assert_eq!(st.plans[&pid].status, "done");
        assert_eq!(st.thread_messages.len(), 1);
        (st.thread_messages[0].clone(), st.message_posts[0].clone())
    });
    check_written(&msg, &td, &final_text, 0);
    assert_eq!(post["references"], json!([{ "type": "user", "id": MEMBER }]), "mention notifiée");
    assert_eq!(post["plan"], json!({ "planId": pid, "n": 1 }));
    assert!(post.get("refs").is_none() && post.get("argsRefs").is_none());
    if std::env::var_os("L15RT_WRITE_FIXTURES").is_some() {
        write_fixture(&msg, &final_text);
    }
}

#[tokio::test]
async fn declaration_d_un_autre_texte_abandon_sans_envoi() {
    let api = FakeApi::new();
    let llm = FakeLlm::start();
    let actions = [json!({ "n": 1, "kind": "message.send", "args": { "threadId": THREAD, "text": "Bonjour" } })];
    let pid = propose(&api, &llm, &args(&actions), auto_init()).await;
    // L'utilisateur a engagé un autre texte (ou un runtime a changé le texte) : le worker n'envoie rien.
    let td = declaration(&pid, 1, DeclarationKind::Send, json!({ "threadId": THREAD }), None, "Autre texte");
    api.decide_with(&pid, &[1], &[(1, td)]);
    assert_eq!(resume(&api, &llm, auto_init()).await, DoneReason::Idle);
    api.with(|st| {
        assert!(st.message_posts.is_empty(), "rien n'est envoyé : {:?}", st.message_posts);
        assert!(st.thread_messages.is_empty());
        let abandoned = &st.abandon_posts.last().expect("abandon déclaré")["abandoned"];
        assert_eq!(abandoned, &json!([{ "n": 1, "state": "failed", "code": "action_not_accepted" }]));
        assert_eq!(st.plans[&pid].state(1), "failed");
    });
    // Déclaration absente : même abandon.
    let api = FakeApi::new();
    let pid = propose(&api, &llm, &args(&actions), auto_init()).await;
    api.decide(&pid, &[1]);
    assert_eq!(resume(&api, &llm, auto_init()).await, DoneReason::Idle);
    api.with(|st| {
        assert!(st.message_posts.is_empty());
        assert_eq!(st.plans[&pid].state(1), "failed");
    });
    // Déclaration d'une autre action (`n` différent) : même abandon.
    let api = FakeApi::new();
    let pid = propose(&api, &llm, &args(&actions), auto_init()).await;
    let td = declaration(&pid, 2, DeclarationKind::Send, json!({ "threadId": THREAD }), None, "Bonjour");
    api.decide_with(&pid, &[1], &[(1, td)]);
    assert_eq!(resume(&api, &llm, auto_init()).await, DoneReason::Idle);
    api.with(|st| assert!(st.message_posts.is_empty()));
}

#[tokio::test]
async fn message_edit_par_argsrefs_d_un_message_send_d_agent() {
    let api = FakeApi::new();
    let llm = FakeLlm::start();
    let actions = [
        json!({ "n": 1, "kind": "message.send", "args": { "threadId": THREAD, "text": "v1" } }),
        json!({ "n": 2, "kind": "message.edit", "args": { "text": "v2" }, "argsRefs": { "messageId": "$1.id" }, "after": [1] }),
    ];
    let pid = propose(&api, &llm, &args(&actions), auto_init()).await;
    api.with(|st| {
        let ex: Vec<&str> = st.plan_posts[0]["plan"]["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["executor"].as_str().unwrap())
            .collect();
        assert_eq!(ex, ["agent", "agent"]);
    });
    let refs = json!({ "messageId": "$1.id" });
    assert_eq!(
        digest_of(&api, &pid, 2),
        Some(target_digest("message.edit", &Map::new(), Some(refs.as_object().unwrap())).unwrap())
    );
    let td1 = declaration(&pid, 1, DeclarationKind::Send, json!({ "threadId": THREAD }), None, "v1");
    let td2 = declaration(&pid, 2, DeclarationKind::Edit, json!({}), Some(refs), "v2");
    api.decide_with(&pid, &[1, 2], &[(1, td1.clone()), (2, td2.clone())]);
    assert_eq!(resume(&api, &llm, auto_init()).await, DoneReason::Idle);
    let (msg, posts) = api.with(|st| {
        assert_eq!(st.plans[&pid].status, "done");
        (st.thread_messages[0].clone(), st.message_posts.clone())
    });
    // Même message, révision 1, même `clientMsgId`, texte engagé par la seconde déclaration.
    check_written(&msg, &td2, "v2", 1);
    assert_eq!(posts.len(), 2);
    let first = parse_m3_iv(posts[0]["iv"].as_str().unwrap()).unwrap();
    let second = parse_m3_iv(posts[1]["iv"].as_str().unwrap()).unwrap();
    assert_eq!(first.client_msg_id, second.client_msg_id);
    assert_eq!(posts[1]["refs"], json!({ "messageId": msg["id"] }));
    assert_eq!(posts[1]["target"], json!({}));
}

#[tokio::test]
async fn message_edit_d_un_message_humain_reste_a_l_appareil() {
    let api = FakeApi::new();
    let llm = FakeLlm::start();
    api.with(|st| {
        st.thread_messages.push(json!({ "id": "cm3human0000000000000001", "threadId": THREAD, "senderId": USER,
            "content": "x", "iv": "m2.AAECAwQFBgcICQoL.c1.c2ln", "replyToId": null, "createdAt": "2026-11-25T09:00:00.000Z" }));
        st.thread_messages.push(json!({ "id": "cm3agent0000000000000001", "threadId": THREAD, "senderId": USER,
            "content": "x", "iv": format!("m3.AAECAwQFBgcICQoL.c1.rt1:{DELEGATION}.c2ln.0"), "replyToId": null,
            "createdAt": "2026-11-25T09:00:00.000Z" }));
        st.runtime_authored.push("cm3agent0000000000000001".into());
    });
    let actions = [
        json!({ "n": 1, "kind": "message.edit", "args": { "messageId": "cm3human0000000000000001", "text": "x" } }),
        json!({ "n": 2, "kind": "message.edit", "args": { "messageId": "cm3agent0000000000000001", "text": "y" } }),
    ];
    propose(&api, &llm, &args(&actions), auto_init()).await;
    api.with(|st| {
        let ex: Vec<&str> = st.plan_posts[0]["plan"]["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["executor"].as_str().unwrap())
            .collect();
        assert_eq!(ex, ["device", "agent"], "seul le message rt1 de la même délégation va au runtime");
        let digests = st.plan_posts[0]["plan"]["serverDigests"].as_array().unwrap();
        assert_eq!(digests.len(), 1, "aucun condensat pour une action d'appareil");
    });
}

/// Reprise qui garde les trames du worker (aucune demande `sign_message` attendue).
async fn resume_frames(api: &FakeApi, llm: &FakeLlm) -> (DoneReason, Vec<String>) {
    llm.push(Script::ok(sse_text(&["Fait."], (5, 2))));
    let (peer, _t) = spawn_worker(api, llm, auto_init(), default_keys(true));
    let done = peer.wait_done().await;
    let raw = peer.raw.lock().unwrap().clone();
    (done, raw)
}

/// Relecture M3 : le message visé n'est plus un `m3` `rt1:` à l'exécution (relu par le worker) ; abandon
/// AVANT toute demande de signature, rien n'est écrit.
#[tokio::test]
async fn message_edit_d_un_message_devenu_non_m3_abandon_avant_signature() {
    let llm = FakeLlm::start();
    let id = "cm3agent0000000000000001";
    // Entre la création du plan et l'exécution, le message est devenu un `m2`, ou un `m3` d'auteur `ai`.
    for iv in ["m2.AAECAwQFBgcICQoL.c1.c2ln", "m3.AAECAwQFBgcICQoL.c1.ai.c2ln.0"] {
        let api = FakeApi::new();
        api.with(|st| {
            st.thread_messages.push(json!({ "id": id, "threadId": THREAD, "senderId": USER,
                "content": "x", "iv": format!("m3.AAECAwQFBgcICQoL.c1.rt1:{DELEGATION}.c2ln.0"), "replyToId": null,
                "createdAt": "2026-11-25T09:00:00.000Z" }));
            st.runtime_authored.push(id.into());
        });
        let actions = [json!({ "n": 1, "kind": "message.edit", "args": { "messageId": id, "text": "y" } })];
        let pid = propose(&api, &llm, &args(&actions), auto_init()).await;
        api.with(|st| assert_eq!(st.plan_posts[0]["plan"]["actions"][0]["executor"], "agent"));
        let td = declaration(&pid, 1, DeclarationKind::Edit, json!({ "messageId": id }), None, "y");
        api.decide_with(&pid, &[1], &[(1, td)]);
        api.with(|st| st.thread_messages[0]["iv"] = json!(iv));
        let (done, raw) = resume_frames(&api, &llm).await;
        assert_eq!(done, DoneReason::Idle);
        assert!(raw.iter().all(|f| !f.contains("sign_message")), "aucune demande de signature ({iv})");
        api.with(|st| {
            assert!(st.message_posts.is_empty(), "rien n'est écrit : {:?}", st.message_posts);
            let abandoned = &st.abandon_posts.last().expect("abandon déclaré")["abandoned"];
            assert_eq!(abandoned, &json!([{ "n": 1, "state": "failed", "code": "action_not_accepted" }]), "{iv}");
        });
    }
}

/// PC111 : un texte à caractère invisible ou de contrôle, même couvert par une déclaration valide (app
/// modifiée), est refusé avant toute demande de signature : rien n'est écrit, jamais de nettoyage silencieux.
#[tokio::test]
async fn texte_a_caracteres_invisibles_abandon_avant_signature() {
    let llm = FakeLlm::start();
    for text in ["Bon\u{200b}jour", "Bonjour\u{e0041}", "Bon\u{202e}jour", "Bon\rjour", "\u{feff}Bonjour"] {
        let api = FakeApi::new();
        let actions = [json!({ "n": 1, "kind": "message.send", "args": { "threadId": THREAD, "text": text } })];
        let pid = propose(&api, &llm, &args(&actions), auto_init()).await;
        let td = declaration(&pid, 1, DeclarationKind::Send, json!({ "threadId": THREAD }), None, text);
        api.decide_with(&pid, &[1], &[(1, td)]);
        let (done, raw) = resume_frames(&api, &llm).await;
        assert_eq!(done, DoneReason::Idle);
        assert!(raw.iter().all(|f| !f.contains("sign_message")), "aucune demande de signature ({text:?})");
        api.with(|st| {
            assert!(st.message_posts.is_empty(), "rien n'est écrit ({text:?})");
            assert!(st.thread_messages.is_empty());
            let abandoned = &st.abandon_posts.last().expect("abandon déclaré")["abandoned"];
            assert_eq!(abandoned, &json!([{ "n": 1, "state": "failed", "code": "action_not_accepted" }]), "{text:?}");
            assert_eq!(st.plans[&pid].state(1), "failed", "{text:?}");
        });
    }
    // Contrôle : un texte avec saut de ligne, tabulation, émoji et sélecteur FE0F reste accepté.
    let api = FakeApi::new();
    let text = "Bonjour\n\tà tous \u{1f44d}\u{fe0f}";
    let actions = [json!({ "n": 1, "kind": "message.send", "args": { "threadId": THREAD, "text": text } })];
    let pid = propose(&api, &llm, &args(&actions), auto_init()).await;
    let td = declaration(&pid, 1, DeclarationKind::Send, json!({ "threadId": THREAD }), None, text);
    api.decide_with(&pid, &[1], &[(1, td)]);
    assert_eq!(resume(&api, &llm, auto_init()).await, DoneReason::Idle);
    api.with(|st| assert_eq!(st.thread_messages.len(), 1, "texte permis écrit"));
}

/// Relecture M5 : plus de 10 jetons `<@:id>` dans le texte engagé : abandon avant toute signature (jamais
/// une liste de références tronquée en silence).
#[tokio::test]
async fn plus_de_dix_mentions_abandon_avant_signature() {
    let api = FakeApi::new();
    let llm = FakeLlm::start();
    let text: String = (0..11).map(|i| format!("<@:cm3user{i:016}> ")).collect();
    let actions = [json!({ "n": 1, "kind": "message.send", "args": { "threadId": THREAD, "text": text } })];
    let pid = propose(&api, &llm, &args(&actions), auto_init()).await;
    let td = declaration(&pid, 1, DeclarationKind::Send, json!({ "threadId": THREAD }), None, &text);
    api.decide_with(&pid, &[1], &[(1, td)]);
    let (done, raw) = resume_frames(&api, &llm).await;
    assert_eq!(done, DoneReason::Idle);
    assert!(raw.iter().all(|f| !f.contains("sign_message")), "aucune demande de signature");
    api.with(|st| {
        assert!(st.message_posts.is_empty());
        assert_eq!(st.plans[&pid].state(1), "failed");
    });
}

#[tokio::test]
async fn mode_plan_tout_message_par_l_appareil() {
    let api = FakeApi::new();
    let llm = FakeLlm::start();
    let actions = [json!({ "n": 1, "kind": "message.send", "args": { "threadId": THREAD, "text": "Bonjour" } })];
    let mut ini = auto_init();
    ini.plan = Some(PlanInit { mode: PlanMode::Plan, concurrency: 2, confirmation_timeout_secs: 604_800 });
    propose(&api, &llm, &args(&actions), ini).await;
    api.with(|st| {
        assert_eq!(st.plan_posts[0]["plan"]["actions"][0]["executor"], "device");
        assert!(st.plan_posts[0]["plan"]["serverDigests"].as_array().unwrap().is_empty());
    });
}

#[tokio::test]
async fn thread_add_members_autonome_cle_scellee_par_le_worker() {
    let api = FakeApi::new();
    let llm = FakeLlm::start();
    let actions =
        [json!({ "n": 1, "kind": "thread.add_members", "args": { "threadId": THREAD, "userIds": [MEMBER] } })];
    let pid = propose(&api, &llm, &args(&actions), auto_init()).await;
    api.with(|st| assert_eq!(st.plan_posts[0]["plan"]["actions"][0]["executor"], "agent", "salon délégué"));
    let target = json!({ "threadId": THREAD, "userIds": [MEMBER] });
    assert_eq!(
        digest_of(&api, &pid, 1),
        Some(target_digest("thread.add_members", target.as_object().unwrap(), None).unwrap())
    );
    api.decide(&pid, &[1]);
    assert_eq!(resume(&api, &llm, auto_init()).await, DoneReason::Idle);
    api.with(|st| {
        assert_eq!(st.plans[&pid].status, "done");
        let post = &st.message_posts[0];
        let members = post["members"].as_array().unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0]["userId"], MEMBER);
        assert!(post.get("commitment").is_none(), "l'API recopie l'enveloppe FC4 elle-même");
    });
    // Salon non délégué : appareil.
    let api = FakeApi::new();
    let actions = [
        json!({ "n": 1, "kind": "thread.add_members", "args": { "threadId": "cm3otherthread00000000001", "userIds": [MEMBER] } }),
    ];
    propose(&api, &llm, &args(&actions), auto_init()).await;
    api.with(|st| assert_eq!(st.plan_posts[0]["plan"]["actions"][0]["executor"], "device"));
}

#[tokio::test]
async fn lecture_w_d_un_salon_delegue() {
    let api = FakeApi::new();
    let llm = FakeLlm::start();
    // Un message humain `m2` chiffré sous la clé du salon.
    let key = SymmetricKey::from_bytes(THREAD_KEY);
    let aad = format!("synco-msg-v2|{THREAD}|{MEMBER}|c1");
    let ct = synco_e2ee::message::encrypt_thread_message_v3(&key, &aad, "Réunion à 15 h", &mut OsRandom).unwrap();
    api.with(|st| {
        st.thread_messages.push(json!({ "id": "cm3m0000000000000000001", "threadId": THREAD, "senderId": MEMBER,
            "content": ct.ciphertext_b64, "iv": format!("m2.{}.c1.c2ln", ct.iv_b64), "replyToId": null,
            "createdAt": "2026-11-25T09:00:00.000Z" }));
    });
    api.deposit_message(M1, "Que dit le salon ?");
    llm.push(Script::ok(sse_tool("c1", "read_thread_messages", &json!({ "threadId": THREAD }), (1, 1))));
    llm.push(Script::ok(sse_text(&["Réunion à 15 h."], (1, 1))));
    let (peer, _t) = spawn_worker(&api, &llm, auto_init(), default_keys(true));
    assert_eq!(peer.wait_done().await, DoneReason::Idle);
    let msgs = api.clear_messages();
    let result = msgs.iter().find(|m| m["role"] == "tool").unwrap()["toolResult"].clone();
    let text = result.to_string();
    assert!(text.contains("Réunion à 15 h"), "{text}");
    assert!(!text.contains(&ct.ciphertext_b64), "jamais de chiffré rendu au modèle");
}

/// Fixture du test croisé : message du worker, mandat v2 `auto` signé par l'utilisateur, certificat du
/// runtime signé par un admin (sa `csk` = celle du superviseur simulé).
fn write_fixture(msg: &Value, final_text: &str) {
    let admin = EcSigningKey::from_scalar(&[0x55; 32]).unwrap();
    let admin_id = "cm3adminexample0000000001";
    let kex = EcSigningKey::from_scalar(&[0x66; 32]).unwrap().public_key().unwrap();
    let csk = TestDelegation::new().csk.public_key().unwrap();
    let keys = RuntimePublicKeys::new([0x11; 32], kex.clone(), csk.clone());
    let cert = RuntimeCertificate {
        org_id: ORG.into(),
        runtime_id: RUNTIME.into(),
        url: "https://runtime.example.com".into(),
        keys,
        admin_id: admin_id.into(),
        issued_at: 1_795_000_000,
        serial: 1,
    };
    let cert_sig = cert.sign(&admin, UrlPolicy::Production).unwrap();
    let fpr = cert.fingerprint_hex().unwrap();
    let ctx = TestDelegation::new().ctx;
    let wrap = "srd1.fixture-l15rt";
    let owner = "ab".repeat(32);
    let signature = sign_mandate_v2(&user_key(), &ctx, &fpr, wrap, &owner, MandateMode::Auto).unwrap();
    let mandate = json!({
        "delegationId": DELEGATION, "userId": USER, "orgId": ORG, "runtimeId": RUNTIME, "scope": "org",
        "iat": ctx.iat, "exp": ctx.exp, "wrapHash": wrap_hash(wrap), "signature": signature,
        "version": 2, "mode": "auto", "ownerRsaSpkiHex": owner,
        "certificate": { "v": 1, "orgId": ORG, "runtimeId": RUNTIME, "url": "https://runtime.example.com",
            "keys": { "sig": b64u(&[0x11; 32]), "kex": kex.to_canonical(), "csk": csk.to_canonical() },
            "adminId": admin_id, "issuedAt": 1_795_000_000u64, "serial": 1, "signature": cert_sig },
    });
    let fixture = json!({
        "description": "Message de salon écrit par le worker en mode autonome (L15-rt) : m3 rt1: à sept parties signé par la csk, enveloppe { salt, text }, mandat v2 auto et certificat du runtime.",
        "orgId": ORG, "threadId": THREAD, "threadKeyHex": hex(&THREAD_KEY),
        "message": msg, "expectedText": final_text,
        "userId": USER, "userSignKey": user_key().public_key().unwrap().to_canonical(),
        "otherSignKey": EcSigningKey::from_scalar(&[0x45; 32]).unwrap().public_key().unwrap().to_canonical(),
        "adminId": admin_id, "adminSignKey": admin.public_key().unwrap().to_canonical(),
        "mandate": mandate,
    });
    let path = format!("{}/tests/fixtures/message-from-worker.json", env!("CARGO_MANIFEST_DIR"));
    std::fs::write(path, serde_json::to_string_pretty(&fixture).unwrap() + "\n").unwrap();
}
