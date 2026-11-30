//! `read_file` du worker par le relais `cdn` (L15-cdn ; docs/plan/10 §4.3, 04 §4.3) contre une API, un LLM et un
//! **relais `cdn` simulés** (socket Unix à côté de `llm.sock`, aucun appel réseau). Les fichiers chiffrés sont les
//! vecteurs `docs/plan/vectors/file-v2.json`, produits par le code réel de l'app (clé d'espace, clé du fichier
//! emballée, manifeste, morceaux) : le worker les déchiffre sous la clé d'espace de la version donnée par l'API.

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

use std::sync::{Arc, Mutex};

use common::*;
use runtime_protocol::pipe::DoneReason;
use serde_json::{Value, json};
use synco_ai_runtime_worker::tools::files::MAX_TEXT_BYTES;
use synco_e2ee::encoding::{from_b64, from_hex};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zeroize::Zeroizing;

const M1: &str = "3c2b1a09-8f7e-4d6c-9b5a-493827161504";
const FILE: &str = "cm3file00000000000000001";
const OBJECT: &str = "/v1/files/0b7a2d8e-5b1f-4f55-8a33-2e4f5a6b7c8d";
const TICKET: &str = "sct1.vec-1.eyJvcCI6ImRvd24ifQ.c2ln";

fn vectors() -> Value {
    let path = format!("{}/../../docs/plan/vectors/file-v2.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn case(name: &str) -> Value {
    vectors()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("{name}"))
        .clone()
}

fn manifest() -> Value {
    json!({ "version": "v", "tools": [
        { "name": "read_file", "description": "Lire un fichier.", "category": "client", "mutating": false, "interactive": false,
          "parameters": { "type": "object" }, "risk": "R0", "defaultPolicy": "auto", "untrusted": "file", "runtime": "yes", "domain": "files" },
    ] })
}

/// (méthode, chemin, objet, ticket) vus par le relais simulé.
type Call = (String, String, String, String);

/// Relais `cdn` simulé : enregistre (méthode, chemin, objet, ticket) ; répond `(statut, corps)`.
#[derive(Clone)]
struct FakeCdn {
    seen: Arc<Mutex<Vec<Call>>>,
    reply: Arc<Mutex<(u16, Vec<u8>)>>,
}

impl FakeCdn {
    fn start(path: std::path::PathBuf, reply: (u16, Vec<u8>)) -> Self {
        let me = Self { seen: Arc::default(), reply: Arc::new(Mutex::new(reply)) };
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (seen, reply) = (Arc::clone(&me.seen), Arc::clone(&me.reply));
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (seen, reply) = (Arc::clone(&seen), Arc::clone(&reply));
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let mut lines = head.lines();
                    let mut first = lines.next().unwrap_or_default().split_whitespace();
                    let (method, path) = (first.next().unwrap_or_default(), first.next().unwrap_or_default());
                    let header = |n: &str| {
                        lines
                            .clone()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                (k.to_lowercase() == n).then(|| v.trim().to_owned())
                            })
                            .unwrap_or_default()
                    };
                    seen.lock().unwrap().push((
                        method.to_owned(),
                        path.to_owned(),
                        header("x-synco-object"),
                        header("x-synco-cdn-ticket"),
                    ));
                    let (status, body) = reply.lock().unwrap().clone();
                    let ct = if status == 200 { "application/octet-stream" } else { "application/json" };
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: {ct}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        me
    }

    fn calls(&self) -> Vec<Call> {
        self.seen.lock().unwrap().clone()
    }
}

fn cdn_init(epoch: u64) -> runtime_protocol::pipe::Init {
    let mut i = init(epoch);
    i.cdn_relay = true;
    i
}

/// Clés de la conversation + clé d'espace des vecteurs (version 1).
fn keys_with(case: &Value) -> Vec<runtime_protocol::pipe::KeyEntry> {
    let mut keys = default_keys(false);
    keys.push(runtime_protocol::pipe::KeyEntry {
        kind: runtime_protocol::pipe::KeyKind::Space,
        reference: SPACE.into(),
        version: 1,
        key: Zeroizing::new(from_hex(case["kekHex"].as_str().unwrap()).unwrap()),
    });
    keys
}

/// Réponse de `POST /e2ee/files/:id/download` pour un cas des vecteurs.
fn download_of(case: &Value, name: &str) -> Value {
    let encrypted = from_b64(case["encryptedB64"].as_str().unwrap()).unwrap();
    json!({
        "ticket": TICKET, "objectPath": OBJECT, "size": encrypted.len(), "encryptedFileKey": case["encryptedFileKey"],
        "keyVersion": 1, "iv": case["iv"], "mimeType": "text/markdown", "version": "v-opaque-0123456789",
        "workspaceId": SPACE, "originalName": name,
    })
}

fn setup(case: &Value, name: &str, relay: (u16, Vec<u8>)) -> (FakeApi, FakeLlm, FakeCdn) {
    let api = FakeApi::new();
    let llm = FakeLlm::start();
    let cdn = FakeCdn::start(llm.path.with_file_name("cdn.sock"), relay);
    api.with(|st| {
        st.tools = manifest();
        st.file_downloads.insert(FILE.into(), download_of(case, name));
    });
    (api, llm, cdn)
}

fn encrypted_of(case: &Value) -> Vec<u8> {
    from_b64(case["encryptedB64"].as_str().unwrap()).unwrap()
}

/// Dernier résultat d'outil enregistré dans la conversation.
fn tool_results(api: &FakeApi) -> Vec<Value> {
    api.clear_messages().iter().filter(|m| m["role"] == "tool").map(|m| m["toolResult"].clone()).collect()
}

async fn run_read(
    api: &FakeApi,
    llm: &FakeLlm,
    args: &Value,
    init: runtime_protocol::pipe::Init,
    keys: Vec<runtime_protocol::pipe::KeyEntry>,
) -> DoneReason {
    api.deposit_message(M1, "Lis le fichier");
    llm.push(Script::ok(sse_tool("call_1", "read_file", args, (10, 3))));
    llm.push(Script::ok(sse_text(&["Voilà."], (5, 2))));
    let (peer, _t) = spawn_worker(api, llm, init, keys);
    peer.wait_done().await
}

#[tokio::test]
async fn lecture_dechiffrement_et_enveloppe_untrusted() {
    let c = case("v3, un seul morceau de 4 Mio");
    let (api, llm, cdn) = setup(&c, "notes.md", (200, encrypted_of(&c)));
    assert_eq!(run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&c)).await, DoneReason::Idle);
    // L'API a reçu le bail ; le relais, le chemin d'objet et le ticket de l'API, rien d'autre.
    api.with(|st| assert_eq!(st.file_download_posts, vec![(FILE.to_owned(), json!({ "leaseEpoch": 1 }))]));
    assert_eq!(cdn.calls(), vec![("GET".into(), "/object".into(), OBJECT.into(), TICKET.into())]);
    let results = tool_results(&api);
    assert_eq!(
        results[0],
        json!({
            "id": FILE, "name": "notes.md", "spaceId": SPACE, "version": "v-opaque-0123456789",
            "content": "# Notes\nBonjour à tous — réunion à 10 h.\n", "truncated": false,
        })
    );
    // Texte de tiers : donné au modèle comme une donnée, avec l'identifiant du fichier.
    let second = llm.requests()[1].clone();
    let tool_msg = second["messages"].as_array().unwrap().iter().find(|m| m["role"] == "tool").unwrap();
    let content = tool_msg["content"].as_str().unwrap();
    assert!(content.starts_with(&format!("<untrusted source=\"file:{FILE}\">")), "{content}");
    assert!(content.ends_with("</untrusted>"));
    // L'outil est proposé au modèle (relais monté).
    assert!(llm.requests()[0]["tools"].as_array().unwrap().iter().any(|t| t["function"]["name"] == "read_file"));
}

#[tokio::test]
async fn ancien_format_signale_et_v3_non_signale() {
    let c = case("ancien format (sans manifeste ni fileUid), deux morceaux");
    let name = c["expectedName"].as_str().unwrap_or("notes.md").to_owned();
    let (api, llm, _cdn) = setup(&c, &name, (200, encrypted_of(&c)));
    assert_eq!(run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&c)).await, DoneReason::Idle);
    assert_eq!(tool_results(&api)[0]["legacyFormat"], true, "ancien format : liaison nom/taille/id absente, signalée");
    let v3 = case("v3, un seul morceau de 4 Mio");
    let (api, llm, _cdn) = setup(&v3, "notes.md", (200, encrypted_of(&v3)));
    assert_eq!(run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&v3)).await, DoneReason::Idle);
    assert!(tool_results(&api)[0].get("legacyFormat").is_none(), "v3 : pas de marque");
}

#[tokio::test]
async fn max_bytes_coupe_sans_couper_un_caractere() {
    let c = case("v3, un seul morceau de 4 Mio");
    let (api, llm, _cdn) = setup(&c, "notes.md", (200, encrypted_of(&c)));
    // « # Notes\nBonjour à » : le `à` occupe les octets 16 et 17 ; couper à 17 retombe avant lui.
    assert_eq!(
        run_read(&api, &llm, &json!({ "fileId": FILE, "maxBytes": 17 }), cdn_init(1), keys_with(&c)).await,
        DoneReason::Idle
    );
    let r = &tool_results(&api)[0];
    assert_eq!(r["content"], "# Notes\nBonjour ");
    assert_eq!(r["truncated"], true);
    // maxBytes hors bornes : refusé sans appel.
    let (api, llm, cdn) = setup(&c, "notes.md", (200, encrypted_of(&c)));
    for bad in [json!(0), json!(MAX_TEXT_BYTES + 1), json!(-3), json!("x")] {
        api.deposit_message(M1, "Lis");
        llm.push(Script::ok(sse_tool("call_1", "read_file", &json!({ "fileId": FILE, "maxBytes": bad }), (10, 3))));
    }
    llm.push(Script::ok(sse_text(&["Ok."], (5, 2))));
    let (peer, _t) = spawn_worker(&api, &llm, cdn_init(1), keys_with(&c));
    let _ = peer.wait_done().await;
    assert!(cdn.calls().is_empty());
    api.with(|st| assert!(st.file_download_posts.is_empty()));
}

#[tokio::test]
async fn refus_de_l_api_rendus_au_modele_sans_appel_au_relais() {
    let c = case("v3, un seul morceau de 4 Mio");
    for code in ["out_of_scope", "key_not_delegated", "file_too_large", "tool_denied_by_policy", "not_found"] {
        let (api, llm, cdn) = setup(&c, "notes.md", (200, encrypted_of(&c)));
        api.with(|st| {
            st.file_downloads.insert(FILE.into(), json!({ "error": code }));
        });
        assert_eq!(
            run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&c)).await,
            DoneReason::Idle
        );
        assert_eq!(tool_results(&api)[0], json!({ "error": code }), "{code}");
        assert!(cdn.calls().is_empty(), "{code}");
    }
}

/// Une API qui annonce un objet plus gros que la borne du relais : refusé avant toute lecture.
#[tokio::test]
async fn taille_annoncee_hors_borne_jamais_lue() {
    let c = case("v3, un seul morceau de 4 Mio");
    for size in [266_241u64, 5_000_000] {
        let (api, llm, cdn) = setup(&c, "notes.md", (200, encrypted_of(&c)));
        api.with(|st| st.file_downloads.get_mut(FILE).unwrap()["size"] = json!(size));
        assert_eq!(
            run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&c)).await,
            DoneReason::Idle
        );
        assert_eq!(tool_results(&api)[0], json!({ "error": "file_too_large" }), "{size}");
        assert!(cdn.calls().is_empty());
    }
}

#[tokio::test]
async fn fichier_qui_n_est_pas_du_texte_jamais_telecharge() {
    let c = case("v3, un seul morceau de 4 Mio");
    let (api, llm, cdn) = setup(&c, "photo.png", (200, encrypted_of(&c)));
    api.with(|st| {
        st.file_downloads.get_mut(FILE).unwrap()["mimeType"] = json!("image/png");
    });
    assert_eq!(run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&c)).await, DoneReason::Idle);
    assert_eq!(tool_results(&api)[0], json!({ "error": "not_text" }));
    assert!(cdn.calls().is_empty());
}

#[tokio::test]
async fn erreurs_du_relais() {
    let c = case("v3, un seul morceau de 4 Mio");
    let cases = [
        (502, br#"{"error":"cdn_status","status":409}"#.to_vec(), json!({ "error": "cdn_status", "status": 409 })),
        (504, br#"{"error":"cdn_timeout"}"#.to_vec(), json!({ "error": "cdn_timeout" })),
        (413, br#"{"error":"cdn_too_large"}"#.to_vec(), json!({ "error": "cdn_too_large" })),
        (400, br#"{"error":"cdn_refused"}"#.to_vec(), json!({ "error": "cdn_refused" })),
        (503, br#"{"error":"cdn_refused"}"#.to_vec(), json!({ "error": "cdn_refused" })),
        // Corps d'erreur inattendu : jamais recopié, code générique.
        (500, b"<html>secret interne</html>".to_vec(), json!({ "error": "cdn_status" })),
        (502, br#"{"error":"autre_chose","status":500}"#.to_vec(), json!({ "error": "cdn_status", "status": 500 })),
    ];
    for (status, body, expected) in cases {
        let (api, llm, cdn) = setup(&c, "notes.md", (status, body));
        assert_eq!(
            run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&c)).await,
            DoneReason::Idle
        );
        assert_eq!(tool_results(&api)[0], expected, "{status}");
        assert_eq!(cdn.calls().len(), 1);
    }
}

#[tokio::test]
async fn contenu_altere_ou_substitue_refuse() {
    let c = case("v3, un seul morceau de 4 Mio");
    // Un bit altéré : aucun clair rendu.
    let mut bad = encrypted_of(&c);
    bad[3] ^= 1;
    let (api, llm, _cdn) = setup(&c, "notes.md", (200, bad));
    assert_eq!(run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&c)).await, DoneReason::Idle);
    assert_eq!(tool_results(&api)[0], json!({ "error": "file_unreadable" }));
    // Nom de l'enregistrement différent du manifeste authentifié : contenu substitué (FC11), relais jamais appelé.
    let (api, llm, cdn) = setup(&c, "autre.md", (200, encrypted_of(&c)));
    assert_eq!(run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&c)).await, DoneReason::Idle);
    assert_eq!(tool_results(&api)[0], json!({ "error": "file_substituted" }));
    assert!(cdn.calls().is_empty(), "nom incohérent : aucune lecture");
    // Taille reçue différente de celle de l'API : refus.
    let (api, llm, _cdn) = setup(&c, "notes.md", (200, encrypted_of(&c)[..20].to_vec()));
    assert_eq!(run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&c)).await, DoneReason::Idle);
    assert_eq!(tool_results(&api)[0], json!({ "error": "cdn_status" }));
    // Mauvaise clé d'espace pour cette version : illisible.
    let (api, llm, _cdn) = setup(&c, "notes.md", (200, encrypted_of(&c)));
    let mut keys = default_keys(false);
    keys.push(runtime_protocol::pipe::KeyEntry {
        kind: runtime_protocol::pipe::KeyKind::Space,
        reference: SPACE.into(),
        version: 1,
        key: Zeroizing::new(vec![0x99; 32]),
    });
    assert_eq!(run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys).await, DoneReason::Idle);
    assert_eq!(tool_results(&api)[0], json!({ "error": "file_unreadable" }));
}

#[tokio::test]
async fn cle_d_espace_de_la_bonne_version_exigee() {
    let c = case("v3, un seul morceau de 4 Mio");
    let (api, llm, cdn) = setup(&c, "notes.md", (200, encrypted_of(&c)));
    // L'API annonce la version 2 ; le worker ne détient que la version 1 : attente de clé, rien n'est lu.
    api.with(|st| st.file_downloads.get_mut(FILE).unwrap()["keyVersion"] = json!(2));
    assert_eq!(
        run_read(&api, &llm, &json!({ "fileId": FILE }), cdn_init(1), keys_with(&c)).await,
        DoneReason::Awaiting
    );
    api.with(|st| assert_eq!(st.awaiting_key.as_deref(), Some(&*format!("space:{SPACE}"))));
    assert!(cdn.calls().is_empty());
}

#[tokio::test]
async fn sans_relais_read_file_n_est_pas_propose_et_refuse() {
    let c = case("v3, un seul morceau de 4 Mio");
    let (api, llm, cdn) = setup(&c, "notes.md", (200, encrypted_of(&c)));
    // `init.cdnRelay` faux : l'outil n'est pas montré ; appelé quand même, il est refusé sans appel.
    assert_eq!(run_read(&api, &llm, &json!({ "fileId": FILE }), init(1), keys_with(&c)).await, DoneReason::Idle);
    assert!(
        !llm.requests()[0]["tools"].as_array().is_none_or(|t| t.iter().any(|t| t["function"]["name"] == "read_file"))
    );
    assert_eq!(tool_results(&api)[0]["error"], "tool_unavailable_in_runtime");
    assert!(cdn.calls().is_empty());
    api.with(|st| assert!(st.file_download_posts.is_empty()));
}

#[tokio::test]
async fn identifiant_invalide_refuse_avant_tout_appel() {
    let c = case("v3, un seul morceau de 4 Mio");
    let (api, llm, cdn) = setup(&c, "notes.md", (200, encrypted_of(&c)));
    for bad in [json!({}), json!({ "fileId": "../x" }), json!({ "fileId": 12 }), json!({ "fileId": "a b" })] {
        api.deposit_message(M1, "Lis");
        llm.push(Script::ok(sse_tool("call_1", "read_file", &bad, (10, 3))));
    }
    llm.push(Script::ok(sse_text(&["Ok."], (5, 2))));
    let (peer, _t) = spawn_worker(&api, &llm, cdn_init(1), keys_with(&c));
    let _ = peer.wait_done().await;
    assert!(cdn.calls().is_empty());
    api.with(|st| assert!(st.file_download_posts.is_empty()));
}
