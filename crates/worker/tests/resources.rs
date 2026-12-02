//! `read_resource` et `search_in_resource` (L17-res ; docs/plan/15 §3, §8) contre une API et un LLM simulés.
//!
//! Chaque test porte une protection de sécurité et échoue sans elle (voir la ligne « Échoue sans » de chacun).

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
use runtime_protocol::pipe::{DoneReason, WorkerMsg};
use serde_json::{Value, json};

const M1: &str = "3c2b1a09-8f7e-4d6c-9b5a-493827161504";
const OTHER_THREAD: &str = "cm3threadother00000000001";

fn manifest() -> Value {
    json!({ "version": "v", "tools": [
        { "name": "read_resource", "description": "Lire.", "category": "client", "mutating": false, "interactive": false,
          "parameters": { "type": "object" }, "risk": "R0", "defaultPolicy": "auto", "untrusted": "search", "runtime": "yes", "domain": "search" },
        { "name": "search_in_resource", "description": "Chercher.", "category": "client", "mutating": false, "interactive": false,
          "parameters": { "type": "object" }, "risk": "R0", "defaultPolicy": "auto", "untrusted": "search", "runtime": "yes", "domain": "search" },
        { "name": "get_context_item", "description": "Relire.", "category": "server", "mutating": false, "interactive": false,
          "parameters": { "type": "object" }, "risk": "R0", "defaultPolicy": "auto", "untrusted": "search", "runtime": "yes", "domain": "search" },
    ] })
}

fn setup() -> (FakeApi, FakeLlm) {
    let api = FakeApi::new();
    let llm = FakeLlm::start();
    api.with(|st| st.tools = manifest());
    (api, llm)
}

/// Joue les appels d'outils dans l'ordre, puis une réponse ; rend ce que le modèle a reçu.
async fn run_calls(
    api: &FakeApi,
    llm: &FakeLlm,
    calls: &[(&str, Value)],
    keys: Vec<runtime_protocol::pipe::KeyEntry>,
) -> (DoneReason, Vec<WorkerMsg>) {
    api.deposit_message(M1, "Va chercher");
    for (i, (name, args)) in calls.iter().enumerate() {
        llm.push(Script::ok(sse_tool(&format!("call_{i}"), name, args, (10, 3))));
    }
    llm.push(Script::ok(sse_text(&["Voilà."], (5, 2))));
    let (peer, _t) = spawn_worker(api, llm, init(1), keys);
    let done = peer.wait_done().await;
    (done, peer.msgs())
}

fn results(api: &FakeApi) -> Vec<Value> {
    api.clear_messages().iter().filter(|m| m["role"] == "tool").map(|m| m["toolResult"].clone()).collect()
}

fn seen_paths(api: &FakeApi) -> Vec<String> {
    api.with(|st| st.seen.iter().map(|s| s.path.clone()).collect())
}

/// Entrée d'index chiffrée sous la clé du salon (format de `SearchSyncService`).
fn index_entry(thread: &str, text: &str) -> Value {
    let payload = json!({ "textContent": text, "vector": [0.1], "metadata": { "senderName": "Alice" } });
    let sealed =
        synco_e2ee::primitives::seal(&THREAD_KEY, b"", payload.to_string().as_bytes(), &mut synco_e2ee::OsRandom)
            .unwrap();
    let (iv, ct) = sealed.split_at(12);
    json!({ "id": format!("i-{thread}"), "workspaceId": SPACE, "threadId": thread, "type": "message",
        "resourceId": format!("msg-{thread}"), "encryptedBlob": synco_e2ee::encoding::b64(ct), "iv": synco_e2ee::encoding::b64(iv) })
}

/// Échoue sans : le refus de `dm`, `support`, `ticket`, `member` avant tout appel (`parse_ref`).
#[tokio::test]
async fn un_mp_n_est_jamais_lu_comme_reference() {
    let (api, llm) = setup();
    let calls = [
        ("read_resource", json!({ "ref": "dm:dm1" })),
        ("read_resource", json!({ "ref": "support:s1" })),
        ("search_in_resource", json!({ "ref": "dm:dm1", "query": "salut" })),
        ("read_resource", json!({ "ref": "member:u1" })),
        ("read_resource", json!({ "ref": "ticket:t1" })),
    ];
    let (done, _) = run_calls(&api, &llm, &calls, default_keys(true)).await;
    assert_eq!(done, DoneReason::Idle);
    for r in results(&api) {
        assert_eq!(r, json!({ "error": "forbidden_kind" }));
    }
    // Aucune requête vers l'API autre que la conversation elle-même : ni outil, ni salon, ni index.
    let paths = seen_paths(&api);
    assert!(paths.iter().all(|p| !p.contains("/tools/") && !p.contains("/e2ee/")), "{paths:?}");
    api.with(|st| assert!(st.tool_runs.is_empty()));
}

/// Échoue sans : le contrôle de la clé de salon avant la lecture (`read_thread_messages` → `NeedKey`).
#[tokio::test]
async fn ressource_hors_delegation_jamais_lue() {
    let (api, llm) = setup();
    // Le salon demandé n'a pas de clé déléguée (seule la clé de THREAD l'est).
    let (done, msgs) = run_calls(
        &api,
        &llm,
        &[("read_resource", json!({ "ref": format!("thread:{OTHER_THREAD}") }))],
        default_keys(true),
    )
    .await;
    assert_eq!(done, DoneReason::Awaiting);
    assert!(
        msgs.iter().any(|m| matches!(m, WorkerMsg::NeedKey(n) if n.kind == "thread" && n.reference == OTHER_THREAD))
    );
    assert!(seen_paths(&api).iter().all(|p| !p.contains("/e2ee/threads/")), "aucune lecture du salon");
    api.with(|st| assert_eq!(st.awaiting_key.as_deref(), Some(&*format!("thread:{OTHER_THREAD}"))));
}

/// Échoue sans : le contrôle de la clé d'espace avant de chercher (`search_indexed` → `NeedKey`), index jamais demandé.
#[tokio::test]
async fn recherche_hors_delegation_jamais_lue() {
    let (api, llm) = setup();
    api.with(|st| {
        st.tool_data.insert("get_context_item".into(), json!({ "kind": "thread", "id": THREAD, "spaceId": SPACE }));
        st.search_index.insert(SPACE.into(), json!({ "indexes": [index_entry(THREAD, "budget secret")] }));
    });
    // Clé de salon mais pas de clé d'espace.
    let (done, msgs) = run_calls(
        &api,
        &llm,
        &[("search_in_resource", json!({ "ref": format!("thread:{THREAD}"), "query": "budget" }))],
        default_keys(false),
    )
    .await;
    assert_eq!(done, DoneReason::Awaiting);
    assert!(msgs.iter().any(|m| matches!(m, WorkerMsg::NeedKey(n) if n.kind == "space" && n.reference == SPACE)));
    assert!(seen_paths(&api).iter().all(|p| !p.contains("search-index")));
}

/// Échoue sans : le contrôle des droits (`get_context_item`) avant l'index, et l'absence de cache (un appel API par lecture).
#[tokio::test]
async fn droits_relus_a_chaque_lecture() {
    let (api, llm) = setup();
    api.with(|st| {
        st.tool_data.insert("get_context_item".into(), json!({ "kind": "task", "id": "t1", "title": "Rapport" }));
    });
    let read = ("read_resource", json!({ "ref": "task:t1" }));
    let (done, _) = run_calls(&api, &llm, &[read.clone(), read.clone()], default_keys(true)).await;
    assert_eq!(done, DoneReason::Idle);
    api.with(|st| {
        let runs: Vec<_> = st.tool_runs.iter().filter(|(n, _)| n == "get_context_item").collect();
        assert_eq!(runs.len(), 2, "chaque lecture repasse par l'API : aucun cache de droits dans le worker");
    });
    assert_eq!(results(&api)[1]["title"], "Rapport");

    // L'utilisateur a perdu l'accès : l'API répond « introuvable », la lecture est refusée, rien de l'ancien contenu.
    let (api, llm) = setup();
    api.with(|st| {
        st.tool_error = Some((404, json!({ "error": "not_found" })));
        st.search_index.insert(SPACE.into(), json!({ "indexes": [index_entry(THREAD, "budget confidentiel")] }));
    });
    let calls = [
        ("read_resource", json!({ "ref": "task:t1" })),
        ("search_in_resource", json!({ "ref": format!("thread:{THREAD}"), "query": "budget" })),
    ];
    let (done, _) = run_calls(&api, &llm, &calls, default_keys(true)).await;
    assert_eq!(done, DoneReason::Idle);
    for r in results(&api) {
        assert!(r.get("error").is_some(), "{r}");
        assert!(!r.to_string().contains("confidentiel"));
    }
    assert!(seen_paths(&api).iter().all(|p| !p.contains("search-index")), "droits refusés : l'index n'est pas lu");
}

/// Échoue sans : le filtre des salons admis (`allowed`) : un salon dont la clé est encore déléguée mais que
/// la liste de l'espace ne montre plus à l'utilisateur ne ressort jamais d'une recherche d'espace.
#[tokio::test]
async fn recherche_d_espace_limitee_aux_salons_visibles() {
    let (api, llm) = setup();
    api.with(|st| {
        // L'espace ne liste que OTHER_THREAD ; THREAD (clé déléguée) n'est plus visible de l'utilisateur.
        st.tool_data.insert(
            "get_context_item".into(),
            json!({ "kind": "space", "id": SPACE, "threads": [{ "id": OTHER_THREAD }] }),
        );
        st.search_index
            .insert(SPACE.into(), json!({ "indexes": [index_entry(THREAD, "budget secret du salon perdu")] }));
    });
    let (done, _) = run_calls(
        &api,
        &llm,
        &[("search_in_resource", json!({ "ref": format!("space:{SPACE}"), "query": "budget" }))],
        default_keys(true),
    )
    .await;
    assert_eq!(done, DoneReason::Idle);
    let r = &results(&api)[0];
    assert_eq!(r["results"], json!([]), "{r}");
    assert!(!r.to_string().contains("secret"));

    // Témoin : le même salon, visible, ressort.
    let (api, llm) = setup();
    api.with(|st| {
        st.tool_data
            .insert("get_context_item".into(), json!({ "kind": "space", "id": SPACE, "threads": [{ "id": THREAD }] }));
        st.search_index.insert(SPACE.into(), json!({ "indexes": [index_entry(THREAD, "budget 2027 validé")] }));
    });
    let (done, _) = run_calls(
        &api,
        &llm,
        &[("search_in_resource", json!({ "ref": format!("space:{SPACE}"), "query": "budget" }))],
        default_keys(true),
    )
    .await;
    assert_eq!(done, DoneReason::Idle);
    assert_eq!(results(&api)[0]["results"][0]["excerpt"], "budget 2027 validé");
}

/// Échoue sans : le plafond de 5 000 entrées par appel (`MAX_INDEX_ENTRIES`, lots de 500).
#[tokio::test]
async fn index_parcouru_par_lots_au_plus_5000_entrees() {
    let (api, llm) = setup();
    let mut entries: Vec<Value> = (0..5_000).map(|i| json!({ "id": format!("j{i}"), "threadId": THREAD })).collect();
    entries.push(index_entry(THREAD, "budget perdu après la limite"));
    api.with(|st| {
        st.tool_data.insert("get_context_item".into(), json!({ "kind": "thread", "id": THREAD, "spaceId": SPACE }));
        st.search_index.insert(SPACE.into(), json!({ "indexes": entries }));
    });
    let (done, _) = run_calls(
        &api,
        &llm,
        &[("search_in_resource", json!({ "ref": format!("thread:{THREAD}"), "query": "budget" }))],
        default_keys(true),
    )
    .await;
    assert_eq!(done, DoneReason::Idle);
    let r = &results(&api)[0];
    assert_eq!(r["scannedEntries"], 5_000);
    assert_eq!(r["truncated"], true);
    assert_eq!(r["results"], json!([]), "l'entrée 5 001 n'est jamais lue");
}

#[tokio::test]
async fn arguments_invalides_et_types_non_lisibles() {
    let (api, llm) = setup();
    let calls = [
        ("read_resource", json!({})),
        ("read_resource", json!({ "ref": "thread" })),
        ("read_resource", json!({ "ref": "url:x" })),
        ("search_in_resource", json!({ "ref": "task:t1", "query": "x" })),
        ("search_in_resource", json!({ "ref": format!("thread:{THREAD}"), "query": "  " })),
    ];
    let (done, _) = run_calls(&api, &llm, &calls, default_keys(true)).await;
    assert_eq!(done, DoneReason::Idle);
    let codes: Vec<String> = results(&api).iter().map(|r| r["error"].as_str().unwrap_or_default().to_owned()).collect();
    assert_eq!(
        codes,
        ["invalid_arguments", "invalid_arguments", "unsupported_kind", "unsupported_kind", "invalid_arguments"]
    );
    api.with(|st| assert!(st.tool_runs.is_empty()));
}

/// Les deux outils sont proposés au modèle quand le manifeste les déclare exécutables par le runtime.
#[tokio::test]
async fn outils_proposes_au_modele() {
    let (api, llm) = setup();
    let (done, _) = run_calls(&api, &llm, &[], default_keys(true)).await;
    assert_eq!(done, DoneReason::Idle);
    let requests = llm.requests();
    let tools: Vec<&str> =
        requests[0]["tools"].as_array().unwrap().iter().map(|t| t["function"]["name"].as_str().unwrap()).collect();
    assert!(tools.contains(&"read_resource") && tools.contains(&"search_in_resource"), "{tools:?}");
}
