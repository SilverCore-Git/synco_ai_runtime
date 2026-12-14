//! Vecteurs des messages écrits par l'agent (L00i, L00j, L15f, L15-rt) rejoués sans modification :
//! `docs/plan/vectors/message-v3.json`, `text-declaration.json`, `plan-kinds.json` (mêmes valeurs que
//! `synco_app/scripts/e2ee-vectors/`, lues par `agentMessage.ts` et `agentMessagePlan.ts`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests : un vecteur illisible doit échouer bruyamment"
)]

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use synco_e2ee::delegation::MandateMode;
use synco_e2ee::ec::EcPublicKey;
use synco_e2ee::encoding::{from_b64u, from_hex, hex};
use synco_e2ee::message::{
    self, DeclarationKind, agent_message_text, declaration_signed_bytes, encode_text_envelope, parse_m3_iv, parse_td,
    parse_text_envelope, target_digest, text_commit, text_salt, text_salt_info, thread_aad_v3, thread_signed_v3,
};
use synco_e2ee::plan::{
    self, ActionKind, Executor, ExecutorFacts, PlanContext, ToolManifest, action_target, conditional_executor,
    parse_arg_ref,
};
use synco_e2ee::secret::SymmetricKey;

fn load(name: &str) -> Value {
    let path = format!("{}/../../docs/plan/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn cases<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().unwrap_or_else(|| panic!("{key} absent")).as_slice()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("champ {key} absent"))
}

fn public_key(raw_hex: &str) -> EcPublicKey {
    let raw = from_hex(raw_hex).unwrap();
    assert_eq!(raw.len(), 65);
    EcPublicKey::from_coordinates(raw[1..33].try_into().unwrap(), raw[33..].try_into().unwrap()).unwrap()
}

#[test]
fn sel_et_empreinte() {
    let v = load("text-declaration.json");
    for c in cases(&v, "saltCases") {
        let ck = SymmetricKey::from_slice(&from_hex(s(c, "ckHex")).unwrap()).unwrap();
        let n = c["n"].as_u64().unwrap();
        assert_eq!(text_salt_info(s(c, "sessionId"), s(c, "planId"), n), s(c, "info"), "{}", s(c, "name"));
        let salt = text_salt(&ck, s(c, "sessionId"), s(c, "planId"), n).unwrap();
        assert_eq!(hex(salt.as_ref()), s(c, "saltHex"), "{}", s(c, "name"));
    }
    for c in cases(&v, "commitCases") {
        assert_eq!(hex(s(c, "text").as_bytes()), s(c, "textUtf8Hex"), "{}", s(c, "name"));
        let salt: [u8; 32] = from_hex(s(c, "saltHex")).unwrap().try_into().unwrap();
        assert_eq!(text_commit(&salt, s(c, "text")), s(c, "textCommitHex"), "{}", s(c, "name"));
    }
}

#[test]
fn texte_final_des_mentions() {
    let v = load("text-declaration.json");
    let list = cases(&v, "agentTextCases");
    assert!(list.len() >= 4);
    for c in list {
        let mentions: Vec<&str> =
            c["mentionUserIds"].as_array().map(|a| a.iter().map(|x| x.as_str().unwrap()).collect()).unwrap_or_default();
        match c.get("expect").and_then(Value::as_str) {
            Some("invalid_input") => assert!(agent_message_text(s(c, "text"), &mentions).is_err(), "{}", s(c, "name")),
            _ => {
                assert_eq!(agent_message_text(s(c, "text"), &mentions).unwrap(), s(c, "finalText"), "{}", s(c, "name"))
            }
        }
    }
}

#[test]
fn declarations_signees_par_l_utilisateur() {
    let v = load("text-declaration.json");
    let user = public_key(s(&v["keys"]["userSignKey"], "publicRawHex"));
    let other = public_key(s(&v["keys"]["otherMemberSignKey"], "publicRawHex"));
    for c in cases(&v, "declarationCases") {
        let name = s(c, "name");
        let parsed = parse_td(s(c, "segment")).unwrap_or_else(|| panic!("{name} : segment illisible"));
        assert_eq!(parsed.canonical, s(c, "canonical"), "{name}");
        assert_eq!(declaration_signed_bytes(&parsed.declaration).unwrap(), s(c, "signed"), "{name}");
        assert_eq!(parsed.signature, from_b64u(s(c, "signatureB64u")).unwrap(), "{name}");
        assert!(user.verify(s(c, "signed").as_bytes(), &parsed.signature), "{name} : signature de l'utilisateur");
        assert!(!other.verify(s(c, "signed").as_bytes(), &parsed.signature), "{name} : autre membre refusé");
        let d = &parsed.declaration;
        assert_eq!(
            message::jcs_target(d.kind.as_str(), &d.target, d.args_refs.as_ref()),
            s(c, "targetCanonical"),
            "{name}"
        );
        assert_eq!(
            target_digest(d.kind.as_str(), &d.target, d.args_refs.as_ref()).unwrap(),
            s(c, "targetDigestHex"),
            "{name}"
        );
        assert_eq!(message::format_td(d, &parsed.signature).unwrap(), s(c, "segment"), "{name} : réécriture");
    }
}

#[test]
fn enveloppe_du_clair() {
    let v = load("text-declaration.json");
    for c in cases(&v, "plaintextCases") {
        let got = parse_text_envelope(s(c, "plaintext"));
        if s(c, "expect") == "ok" {
            let (salt, text) = got.unwrap_or_else(|| panic!("{}", s(c, "name")));
            assert_eq!(hex(&salt), s(c, "saltHex"));
            assert_eq!(text, s(c, "text"));
            assert_eq!(encode_text_envelope(s(c, "saltHex"), s(c, "text")).unwrap(), s(c, "plaintext"));
        } else {
            assert!(got.is_none(), "{}", s(c, "name"));
        }
    }
}

#[test]
fn octets_m3_et_septieme_partie() {
    let v = load("text-declaration.json");
    for c in cases(&v, "cskBytesCases") {
        let rev = c["rev"].as_u64().unwrap();
        let (t, sender, cmid, author) = (s(c, "threadId"), s(c, "senderId"), s(c, "clientMsgId"), s(c, "author"));
        assert_eq!(thread_aad_v3(t, sender, cmid, author, rev), s(c, "aad"));
        let signed =
            thread_signed_v3(t, sender, cmid, author, s(c, "ivB64"), s(c, "ciphertextB64"), rev, Some(s(c, "td")));
        assert_eq!(signed, s(c, "signed"));
        let p = parse_m3_iv(s(c, "iv")).unwrap();
        assert_eq!(p.td.as_deref(), Some(s(c, "td")));
        assert_eq!(message::format_m3_iv(&p).unwrap(), s(c, "iv"));
    }
    for c in cases(&v, "parseCases") {
        let got = parse_m3_iv(s(c, "iv"));
        match s(c, "expect") {
            "ok" => assert_eq!(got.unwrap().td.as_deref(), c["td"].as_str(), "{}", s(c, "name")),
            _ => assert!(got.is_err(), "{}", s(c, "name")),
        }
    }
    let m = load("message-v3.json");
    for c in cases(&m, "parseCases") {
        let got = parse_m3_iv(s(c, "iv"));
        match s(c, "expect") {
            "ok" => {
                let p = got.unwrap_or_else(|_| panic!("{}", s(c, "name")));
                let want = &c["parsed"];
                assert_eq!((p.iv.as_str(), p.client_msg_id.as_str()), (s(want, "iv"), s(want, "clientMsgId")));
                assert_eq!((p.author.as_str(), p.signature.as_str()), (s(want, "author"), s(want, "signature")));
                assert_eq!(p.rev, want["rev"].as_u64().unwrap());
            }
            // Lisible, signature vide : le lecteur rend `invalid`.
            "invalid" => assert!(got.unwrap().signature.is_empty(), "{}", s(c, "name")),
            // m2 et ancien format : pas des `m3`.
            _ => assert!(got.is_err(), "{}", s(c, "name")),
        }
    }
    for c in cases(&m, "bytesCases").iter().filter(|c| c.get("threadId").is_some()) {
        let rev = c["rev"].as_u64().unwrap();
        let (t, sender, cmid, author) = (s(c, "threadId"), s(c, "senderId"), s(c, "clientMsgId"), s(c, "author"));
        assert_eq!(thread_aad_v3(t, sender, cmid, author, rev), s(c, "aad"), "{}", s(c, "name"));
        let signed = thread_signed_v3(t, sender, cmid, author, s(c, "ivB64"), s(c, "ciphertextB64"), rev, None);
        assert_eq!(signed, s(c, "signed"), "{}", s(c, "name"));
    }
}

#[test]
fn chiffrement_m3_aller_retour() {
    let key = SymmetricKey::from_slice(&[7u8; 32]).unwrap();
    let aad = thread_aad_v3("t1", "u1", "c1", "rt1:a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", 0);
    let ct = message::encrypt_thread_message_v3(&key, &aad, "{\"salt\":\"x\"}", &mut synco_e2ee::OsRandom).unwrap();
    let back = message::decrypt_thread_message(&key, &ct.iv_b64, aad.as_bytes(), &ct.ciphertext_b64);
    assert_eq!(back.as_deref(), Some("{\"salt\":\"x\"}"));
    let other = thread_aad_v3("t2", "u1", "c1", "rt1:a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", 0);
    assert!(message::decrypt_thread_message(&key, &ct.iv_b64, other.as_bytes(), &ct.ciphertext_b64).is_none());
}

fn all_tools() -> ExecutorFacts {
    let tools = [
        "send_message",
        "forward_message",
        "edit_message",
        "send_dm",
        "edit_dm",
        "update_text_file",
        "add_space_members",
        "add_thread_members",
        "create_support_ticket",
        "reply_support_ticket",
    ];
    ExecutorFacts { available_tools: tools.iter().map(|t| (*t).to_owned()).collect(), ..ExecutorFacts::default() }
}

#[test]
fn validation_des_kinds_de_l00i() {
    let v = load("plan-kinds.json");
    let manifest = ToolManifest::from_json(&Value::Array(Vec::new()));
    let facts = all_tools();
    let session = s(&v["ids"], "sessionId");
    for c in cases(&v, "validationCases") {
        let ctx = PlanContext {
            session_id: session,
            max_lifetime_secs: 604_800,
            manifest: &manifest,
            mode: MandateMode::Plan,
            create_thread_ask: true,
            facts: &facts,
        };
        let got = plan::validate_plan(&c["plan"], &ctx);
        match s(c, "expect") {
            "ok" => assert!(got.is_ok(), "{} : {:?}", s(c, "name"), got.err()),
            _ => assert!(got.is_err(), "{}", s(c, "name")),
        }
    }
    // Mentions : 10 au plus (alignement de 12 §4.2 sur l'outil `send_message` et l'app, L15-rt).
    let plan_with = |mentions: usize| {
        let ids: Vec<String> = (0..mentions).map(|i| format!("cm3userexample{i:011}")).collect();
        json!({ "v": 1, "planId": "6c2d3e4f-5061-4b72-8c83-a4b5c6d7e8f9", "sessionId": session, "toolCallId": "c",
            "createdAt": 1, "expiresAt": 2, "summary": "s",
            "actions": [{ "n": 1, "kind": "message.send", "args": { "threadId": "t1", "text": "x", "mentionUserIds": ids } }] })
    };
    let ctx = PlanContext {
        session_id: session,
        max_lifetime_secs: 604_800,
        manifest: &manifest,
        mode: MandateMode::Plan,
        create_thread_ask: true,
        facts: &facts,
    };
    assert!(plan::validate_plan(&plan_with(10), &ctx).is_ok());
    assert!(plan::validate_plan(&plan_with(11), &ctx).is_err());
    // Outil du kind absent (ou `deny`) : kind refusé, comme `declaredToolAvailable` de l'app.
    let none = ExecutorFacts::default();
    let ctx = PlanContext { facts: &none, ..ctx };
    assert!(plan::validate_plan(&plan_with(1), &ctx).is_err());
}

fn executor_case(c: &Value) -> Executor {
    let mode = if s(c, "mode") == "auto" { MandateMode::Auto } else { MandateMode::Plan };
    let action = c["action"].as_object().unwrap();
    let kind = ActionKind::parse(s(&c["action"], "kind")).unwrap();
    let mut facts = ExecutorFacts::default();
    if c.get("targetAuthorSameUserRuntime").and_then(Value::as_bool) == Some(true) {
        facts.runtime_authored_messages.insert(s(&c["action"]["args"], "messageId").to_owned());
    }
    for t in c.get("delegatedThreads").and_then(Value::as_array).into_iter().flatten() {
        facts.delegated_threads.insert(t.as_str().unwrap().to_owned());
    }
    // Actions antérieures : `refExecutors` / `refKinds` (`"m"` → exécutant, kind).
    let n = action["n"].as_u64().unwrap();
    let mut prior = vec![(ActionKind::ServerCall, Executor::Device); usize::try_from(n - 1).unwrap()];
    for (m, ex) in c.get("refExecutors").and_then(Value::as_object).into_iter().flatten() {
        let i = m.parse::<usize>().unwrap() - 1;
        let k = ActionKind::parse(c["refKinds"][m].as_str().unwrap()).unwrap();
        prior[i] = (k, Executor::parse(ex.as_str().unwrap()).unwrap());
    }
    conditional_executor(kind, action, mode, &facts, &prior)
}

#[test]
fn executant_conditionnel() {
    for file in ["plan-kinds.json", "text-declaration.json"] {
        let v = load(file);
        for c in cases(&v, "executorCases") {
            assert_eq!(executor_case(c).as_str(), s(c, "expect"), "{file} : {}", s(c, "name"));
        }
    }
}

#[test]
fn condensats_et_verrou_de_cible() {
    let v = load("plan-kinds.json");
    for c in cases(&v, "targetDigests") {
        let i = &c["input"];
        let refs = i.get("argsRefs").and_then(Value::as_object);
        assert_eq!(message::jcs_target(s(i, "kind"), i["target"].as_object().unwrap(), refs), s(c, "canonical"));
        assert_eq!(target_digest(s(i, "kind"), i["target"].as_object().unwrap(), refs).unwrap(), s(c, "sha256Hex"));
    }
    // Verrou de l'API (12 §8.4 point 6), forme de référence : condensat de l'appel, `refs` = sorties
    // enregistrées, puis `target ∪ refs` = cible réelle (`userIds` comparés comme ensembles).
    for c in cases(&v, "targetLockCases") {
        let call = &c["call"];
        let target = call["target"].as_object().unwrap();
        let refs = call.get("argsRefs").and_then(Value::as_object);
        let mut ok = target_digest(s(call, "kind"), target, refs).unwrap() == s(c, "digest");
        let mut effective: Map<String, Value> = target.clone();
        let given = call.get("refs").and_then(Value::as_object);
        for (f, r) in refs.into_iter().flatten() {
            let (m, export) = parse_arg_ref(r.as_str().unwrap()).unwrap();
            let recorded = c["recordedOutputs"][m.to_string()][export].as_str();
            let value = given.and_then(|g| g.get(f)).and_then(Value::as_str);
            ok &= value.is_some() && value == recorded;
            effective.insert(f.clone(), json!(value));
        }
        let norm = |m: &Map<String, Value>| -> BTreeMap<String, Value> {
            m.iter()
                .map(|(k, v)| {
                    let v = match v.as_array() {
                        Some(a) => {
                            let mut ids: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
                            ids.sort_unstable();
                            ids.dedup();
                            json!(ids)
                        }
                        None => v.clone(),
                    };
                    (k.clone(), v)
                })
                .collect()
        };
        ok &= norm(&effective) == norm(c["routeTarget"].as_object().unwrap());
        assert_eq!(if ok { "ok" } else { "action_not_accepted" }, s(c, "expect"), "{}", s(c, "name"));
    }
    // `action_target` : `userIds` triés et sans doublon, champ venu par `argsRefs` absent de `target`.
    let a = json!({ "n": 2, "kind": "thread.add_members", "args": { "userIds": ["b", "a", "b"] }, "argsRefs": { "threadId": "$1.id" } });
    let (kind, target, refs) = action_target(a.as_object().unwrap()).unwrap();
    assert_eq!(kind, ActionKind::ThreadAddMembers);
    assert_eq!(Value::Object(target), json!({ "userIds": ["a", "b"] }));
    assert_eq!(refs.map(Value::Object), Some(json!({ "threadId": "$1.id" })));
    assert_eq!(DeclarationKind::parse("message.edit"), Some(DeclarationKind::Edit));
}
