//! Test d'intégration local : le superviseur contre une API simulée (HTTP + flux WebSocket) qui
//! vérifie **chaque** requête signée avec la règle de l'API, et un aller-retour
//! client → superviseur → bouchon de worker → client.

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

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use synco_ai_runtime::config::Config;
use synco_ai_runtime::launcher::InProcessStubLauncher;
use synco_ai_runtime::seal::{self, Backend, KdfParams, PassphraseSource};
use synco_e2ee::delegation::{self, DelegationContext, DelegationKey, EntryKind, Scope};
use synco_e2ee::ec::EcSigningKey;
use synco_e2ee::runtime_cert::{self, ChallengePurpose, ChallengeRequestV2, RuntimeCertificate, RuntimeCsk, UrlPolicy};
use synco_e2ee::session::{self, FieldName};
use synco_e2ee::{OsRandom, SymmetricKey};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use zeroize::Zeroizing;

use common::{MockApi, ORG};

const ORIGIN: &str = "https://app.example.com";
const PUBLIC_URL: &str = "https://runtime.example.com";
const USER: &str = "66666666-7777-4888-9999-aaaaaaaaaaaa";
const BAD_USER: &str = "77777777-7777-4888-9999-aaaaaaaaaaaa";
const SESSION: &str = "0f0e0d0c-0b0a-4908-8706-050403020100";
const AUTH: &str = "9e8d7c6b-5a49-4382-9170-6f5e4d3c2b1a";
const DASH_PW: &str = "mot de passe du dashboard de test";
const PASSPHRASE: &str = "phrase de passe des tests d'intégration";
const CK: [u8; 32] = [0xdd; 32];
const THREAD_KEY: [u8; 32] = [0xbb; 32];
/// Salon dont la clé n'arrive que plus tard (entrée tenue à part : `Env::late_entry`).
const THREAD_LATE: &str = "cm3threadlate000000000001";
const LATE_KEY: [u8; 32] = [0xcc; 32];
/// Salons de la rafale (clés détenues dès le départ).
const BURST: usize = 12;
const BURST_KEY: [u8; 32] = [0xdd; 32];

fn burst_thread(i: usize) -> String {
    format!("cm3threadburst{i:012}")
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn backend() -> Backend {
    Backend::Passphrase {
        source: PassphraseSource::Provided(Zeroizing::new(PASSPHRASE.into())),
        kdf: KdfParams { m_kib: 256, t: 1, p: 1 },
    }
}

struct Env {
    _dir: tempfile::TempDir,
    state_dir: std::path::PathBuf,
    api: MockApi,
    running: synco_ai_runtime::app::Running,
    keys_secret: Zeroizing<Vec<u8>>,
    /// Entrée `thread` de `THREAD_LATE`, scellée pour `d-good`, pas encore servie par l'API.
    late_entry: Value,
    /// Configuration TOML du superviseur (pour le redémarrer à l'identique).
    config_text: String,
    /// Clé de signature d'identité de `USER` (transitions d'identité).
    user_key: EcSigningKey,
}

/// Mandat de la délégation de `USER` (03 §4.1).
#[derive(Clone, Copy)]
enum Mandate {
    /// Mandat v1 (lu comme `plan`).
    V1,
    /// Mandat v2 avec ce mode et l'empreinte RSA du propriétaire.
    V2(delegation::MandateMode, &'static str),
}

/// Empreinte RSA du propriétaire signée dans les mandats v2 de test (clé synthétique de seed 1).
fn owner_pin() -> &'static str {
    static PIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PIN.get_or_init(|| spki(1))
}

/// Délégation : mandat signé par `signer`, enveloppe vers `kex`, entrées `conv` et `thread`.
#[allow(clippy::too_many_arguments, reason = "paramètres indépendants d'un banc d'essai")]
fn delegation_record(
    kex: &str,
    fpr: &str,
    runtime_id: &str,
    user: &str,
    delegation_id: &str,
    signer: &EcSigningKey,
    served_exp_shift: u64,
    mandate: Mandate,
) -> (Value, Vec<Value>) {
    let iat = now() - 60;
    let ctx = DelegationContext {
        user_id: user.into(),
        org_id: ORG.into(),
        runtime_id: runtime_id.into(),
        delegation_id: delegation_id.into(),
        scope: Scope::Org,
        iat,
        exp: iat + 7 * 86_400,
    };
    let dk = DelegationKey::generate(&mut OsRandom).unwrap();
    let wrap = delegation::seal_delegation_v2(&ctx, kex, &dk, &mut OsRandom).unwrap();
    let sig = match mandate {
        Mandate::V1 => delegation::sign_mandate(signer, &ctx, fpr, &wrap).unwrap(),
        Mandate::V2(mode, pin) => delegation::sign_mandate_v2(signer, &ctx, fpr, &wrap, pin, mode).unwrap(),
    };
    let entry = |kind: EntryKind, r: &str, k: [u8; 32], id: &str| {
        let ct = delegation::seal_entry(&dk, &ctx, kind, r, 1, &SymmetricKey::from_bytes(k), &mut OsRandom).unwrap();
        json!({ "id": id, "kind": kind.as_str(), "ref": r, "version": 1, "ciphertext": ct })
    };
    let mut entries = vec![
        entry(EntryKind::Conv, SESSION, CK, "e1"),
        entry(EntryKind::Thread, "cm3threadexample000000001", THREAD_KEY, "e2"),
    ];
    entries.extend((0..BURST).map(|i| entry(EntryKind::Thread, &burst_thread(i), BURST_KEY, &format!("b{i}"))));
    // Toujours en dernier : l'appelant la retire pour la servir plus tard.
    entries.push(entry(EntryKind::Thread, THREAD_LATE, LATE_KEY, "e-late"));
    // Enregistrement servi par l'API (éventuellement altéré : `exp` différent de l'AAD).
    let mut record = json!({
        "delegationId": delegation_id, "userId": user, "scope": "org",
        "iat": ctx.iat, "exp": ctx.exp + served_exp_shift, "wrap": wrap, "mandateSignature": sig,
    });
    if let Mandate::V2(mode, pin) = mandate {
        record["mandateVersion"] = json!(2);
        record["mode"] = json!(mode.as_str());
        record["ownerRsaSpkiHex"] = json!(pin);
    }
    (record, entries)
}

async fn setup() -> Env {
    // Mandat v2 `auto` : seul à pouvoir faire signer une enveloppe `rt1` (12 §10.3).
    setup_hops_mandate(
        Arc::new(InProcessStubLauncher),
        0,
        None,
        "http://127.0.0.1:9/v1",
        0,
        Mandate::V2(delegation::MandateMode::Auto, owner_pin()),
        "",
    )
    .await
}

async fn setup_with(launcher: Arc<dyn synco_ai_runtime::launcher::WorkerLauncher>) -> Env {
    setup_full(launcher, 0).await
}

async fn setup_full(launcher: Arc<dyn synco_ai_runtime::launcher::WorkerLauncher>, slow_entries_ms: u64) -> Env {
    setup_policy(launcher, slow_entries_ms, None).await
}

async fn setup_policy(
    launcher: Arc<dyn synco_ai_runtime::launcher::WorkerLauncher>,
    slow_entries_ms: u64,
    policy: Option<Value>,
) -> Env {
    setup_llm(launcher, slow_entries_ms, policy, "http://127.0.0.1:9/v1").await
}

async fn setup_llm(
    launcher: Arc<dyn synco_ai_runtime::launcher::WorkerLauncher>,
    slow_entries_ms: u64,
    policy: Option<Value>,
    llm_base_url: &str,
) -> Env {
    setup_hops(launcher, slow_entries_ms, policy, llm_base_url, 0).await
}

/// Comme `setup_llm`, avec `listen.trust_proxy_hops = listen_hops` (le `[dashboard]` reste par défaut).
async fn setup_hops(
    launcher: Arc<dyn synco_ai_runtime::launcher::WorkerLauncher>,
    slow_entries_ms: u64,
    policy: Option<Value>,
    llm_base_url: &str,
    listen_hops: usize,
) -> Env {
    setup_hops_mandate(launcher, slow_entries_ms, policy, llm_base_url, listen_hops, Mandate::V1, "").await
}

/// Comme `setup_hops`, avec le mandat de `USER` et des lignes de configuration TOML en plus.
async fn setup_hops_mandate(
    launcher: Arc<dyn synco_ai_runtime::launcher::WorkerLauncher>,
    slow_entries_ms: u64,
    policy: Option<Value>,
    llm_base_url: &str,
    listen_hops: usize,
    mandate: Mandate,
    extra_config: &str,
) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("etat");
    // Clés générées et scellées par phrase de passe (comme au premier démarrage).
    let keys = seal::create(&state_dir, &backend()).unwrap();
    // Dashboard (L08) : un mot de passe est défini, le dashboard démarre sur 127.0.0.1:0.
    synco_ai_runtime::dashboard::auth::set_password(
        &state_dir,
        DASH_PW,
        synco_ai_runtime::seal::KdfParams { m_kib: 256, t: 1, p: 1 },
    )
    .unwrap();
    let keys_secret = keys.to_secret_bytes();
    let ticket_key = SigningKey::from_bytes(&[0x2c; 32]);
    let api = common::start(keys.runtime_id(), keys.sig().verifying_key(), ticket_key).await;

    // Certificat signé par un admin, portant nos clés et notre URL.
    let admin = EcSigningKey::generate(&mut OsRandom).unwrap();
    let cert = RuntimeCertificate {
        org_id: ORG.into(),
        runtime_id: keys.runtime_id().into(),
        url: PUBLIC_URL.into(),
        keys: keys.public().clone(),
        admin_id: "11111111-2222-4333-8444-555555555555".into(),
        issued_at: now(),
        serial: 1,
    };
    let signature = cert.sign(&admin, UrlPolicy::Production).unwrap();
    let jwk = |k: String| serde_json::from_str::<Value>(&k).unwrap();
    let certificate = json!({
        "v": 2, "orgId": ORG, "runtimeId": keys.runtime_id(), "url": PUBLIC_URL,
        "keys": { "sig": keys.public().sig_b64u(), "kex": jwk(keys.public().kex.canonical()), "csk": jwk(keys.public().csk.canonical()) },
        "adminId": cert.admin_id, "issuedAt": cert.issued_at, "serial": 1, "signature": signature,
    });

    // Utilisateur légitime ; un second dont l'API sert une délégation altérée (`exp`).
    let user_key = EcSigningKey::generate(&mut OsRandom).unwrap();
    let bad_key = EcSigningKey::generate(&mut OsRandom).unwrap();
    let kex = keys.public().kex.canonical();
    let fpr = keys.fingerprint_hex().to_owned();
    let (mut good, mut good_entries) =
        delegation_record(&kex, &fpr, keys.runtime_id(), USER, "d-good", &user_key, 0, mandate);
    good["displayName"] = json!("Alice\u{7} Martin");
    let late_entry = good_entries.pop().unwrap();
    let (bad, mut bad_entries) =
        delegation_record(&kex, &fpr, keys.runtime_id(), BAD_USER, "d-bad", &bad_key, 3_600, Mandate::V1);
    bad_entries.pop();
    api.with(|st| {
        st.slow_entries_ms = slow_entries_ms;
        st.policy = policy;
        st.paired = true;
        st.certificate = certificate;
        st.delegations = vec![good, bad];
        st.entries.insert("d-good".into(), good_entries);
        st.entries.insert("d-bad".into(), bad_entries);
        st.sign_keys.insert(USER.into(), user_key.public_key().unwrap().to_canonical());
        st.sign_keys.insert(BAD_USER.into(), bad_key.public_key().unwrap().to_canonical());
        st.conversations.insert(SESSION.into(), common::Conversation { auth_id: AUTH.into(), ..Default::default() });
    });

    let config_text = format!(
        r#"
public_url = "{PUBLIC_URL}"
api_url = "{}"
state_dir = "{}"
allowed_origins = ["{ORIGIN}"]
log_level = "debug"
[listen]
public = "127.0.0.1:0"
dashboard = "127.0.0.1:0"
trust_proxy_hops = {listen_hops}
{extra_config}
[limits]
idle_shutdown_secs = 1
shutdown_grace_secs = 2
[llm.providers.openai]
base_url = "{llm_base_url}"
"#,
        api.url(),
        state_dir.display()
    );
    let config = Config::parse(&config_text).unwrap();
    let keys = seal::load(&state_dir, &backend()).unwrap().unwrap();
    let running = synco_ai_runtime::app::start(config, keys, launcher, BTreeMap::new()).await.unwrap();
    Env { _dir: dir, state_dir, api, running, keys_secret, late_entry, config_text, user_key }
}

/// Arrête le superviseur, laisse `between` agir sur le répertoire d'état, puis le relance avec les
/// mêmes clés, la même configuration et la même API.
async fn restart(env: Env, between: impl FnOnce(&std::path::Path)) -> Env {
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
    between(&env.state_dir);
    let config = Config::parse(&env.config_text).unwrap();
    let keys = seal::load(&env.state_dir, &backend()).unwrap().unwrap();
    let hellos = env.api.with(|st| st.stream_hellos);
    let running =
        synco_ai_runtime::app::start(config, keys, Arc::new(InProcessStubLauncher), BTreeMap::new()).await.unwrap();
    wait_until("flux rouvert", || env.api.with(|st| st.stream_hellos > hellos)).await;
    Env { running, ..env }
}

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("délai dépassé : {what}");
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(env: &Env, session: &str, origin: &str) -> Result<Ws, u16> {
    let url = format!("ws://{}/v1/conversations/{session}/ws", env.running.public_addr);
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert("origin", origin.parse().unwrap());
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(e) => panic!("{e}"),
    }
}

async fn next_json(ws: &mut Ws) -> Value {
    loop {
        let msg =
            tokio::time::timeout(Duration::from_secs(10), ws.next()).await.expect("trame attendue").unwrap().unwrap();
        match msg {
            Message::Text(t) => return serde_json::from_str(t.as_str()).unwrap(),
            Message::Close(f) => {
                let f = f.unwrap();
                return json!({ "closed": u16::from(f.code), "reason": f.reason.as_str() });
            }
            _ => {}
        }
    }
}

fn ticket(env: &Env, overrides: Value) -> String {
    let t = now();
    let mut claims = json!({
        "op": "connect", "sub": USER, "org": ORG, "rt": env.running.runtime.keys.runtime_id(), "conv": SESSION,
        "iat": t, "exp": t + 300,
    });
    for (k, v) in overrides.as_object().unwrap() {
        claims[k] = v.clone();
    }
    env.api.ticket(&claims)
}

async fn hello(ws: &mut Ws, ticket: &str) -> Value {
    ws.send(Message::Text(json!({ "v": 1, "t": "hello", "ticket": ticket, "resume": null }).to_string().into()))
        .await
        .unwrap();
    next_json(ws).await
}

async fn authorize(env: &Env) {
    // L'autorisation arrive par le flux de notifications (04 §6).
    wait_until("flux ouvert", || env.api.with(|st| st.stream_hellos > 0)).await;
    env.api.push(json!({ "type": "conversation.authorized", "sessionId": SESSION, "userId": USER, "authId": AUTH }));
    let rt = Arc::clone(&env.running.runtime);
    for _ in 0..100 {
        if rt.state.lock().await.auths.get(SESSION).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("autorisation non reçue");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aller_retour_client_superviseur_worker() {
    aller_retour(setup().await, synco_ai_runtime_worker::stub::STUB_REPLY).await;
}

/// Réponse du fournisseur simulé derrière le mandataire LLM.
const LLM_REPLY: &str = "Bonjour depuis le worker isolé (L07).";

/// Fournisseur compatible OpenAI simulé (HTTP sur la boucle locale, admis par le mandataire) :
/// vérifie la clé injectée par le mandataire et rejoue un flux SSE.
async fn fake_provider() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/v1", listener.local_addr().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = Arc::clone(&seen2);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(p) = text.find("\r\n\r\n") {
                        let len: usize = text
                            .get(..p)
                            .unwrap()
                            .lines()
                            .find_map(|l| {
                                l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if buf.len() >= p + 4 + len {
                            break;
                        }
                    }
                }
                seen.lock().unwrap().push(String::from_utf8_lossy(&buf).to_string());
                let mut body = String::new();
                for part in ["Bonjour depuis", " le worker isolé (L07)."] {
                    body.push_str(&format!(
                        "data: {}\n\n",
                        json!({ "choices": [{ "index": 0, "delta": { "content": part } }] })
                    ));
                }
                body.push_str(&format!(
                    "data: {}\n\n",
                    json!({ "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }] })
                ));
                body.push_str(&format!("data: {}\n\n", json!({ "choices": [], "usage": { "prompt_tokens": 30, "completion_tokens": 9, "total_tokens": 39 } })));
                body.push_str("data: [DONE]\n\n");
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (base, seen)
}

/// Même scénario avec le **vrai** bac à sable (L06) et la **vraie** boucle d'agent (L07) : le
/// worker est un processus isolé, relancé depuis le binaire du superviseur, qui appelle le
/// fournisseur par le mandataire LLM (clé ajoutée par le superviseur). Sur l'hôte seulement, dans
/// un cgroup délégué (`crates/supervisor/tests/sandbox-host.sh`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "noyau : espaces de noms, cgroup délégué (tests/sandbox-host.sh)"]
async fn aller_retour_avec_bac_a_sable() {
    use synco_ai_runtime::config::ProviderSecret;
    use synco_ai_runtime::sandbox::{Mode, SandboxLauncher, SandboxSettings, proxy::LlmProxy};
    let run = tempfile::Builder::new().prefix("l06").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let settings = SandboxSettings {
        program: Some(env!("CARGO_BIN_EXE_synco-ai-runtime").into()),
        cgroup_root: None,
        run_dir: run.path().join("w"),
    };
    let (base, seen) = fake_provider().await;
    let secrets = BTreeMap::from([("openai".to_owned(), ProviderSecret(Zeroizing::new(b"sk-test-l07".to_vec())))]);
    let launcher =
        SandboxLauncher::new(&settings, Mode::Sandboxed, LlmProxy::new(secrets, Default::default()).unwrap())
            .await
            .unwrap();
    // Plafonds réalistes : ceux de la politique par défaut du simulateur (1 000 tokens) sont
    // inférieurs à la réservation du mandataire pour une vraie requête (prompt + outils).
    let policy = json!({
        "v": 1, "orgId": ORG, "defaultProvider": "openai", "reasoningEffort": "medium",
        "providers": [{ "id": "openai", "modelId": "gpt-test" }],
        "runtime": { "enabled": true, "maxDelegationDays": 7, "toolPolicy": {},
            "limits": { "maxStepsPerTurn": 10, "maxTokensPerConversation": 200000, "maxTokensPerTurn": 100000,
                "maxTurnDurationSecs": 60, "maxOutputTokensPerCall": 1000 } }
    });
    aller_retour(setup_llm(Arc::new(launcher), 0, Some(policy), &base).await, LLM_REPLY).await;
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "un appel au fournisseur");
    let req = seen[0].to_lowercase();
    assert!(req.starts_with("post /v1/chat/completions "), "{}", req.lines().next().unwrap_or_default());
    assert!(req.contains("authorization: bearer sk-test-l07"), "clé ajoutée par le mandataire, jamais par le worker");
    assert!(seen[0].contains("Bonjour"), "message déchiffré par le worker pour le fournisseur");
}

async fn aller_retour(env: Env, expected: &str) {
    let rt = Arc::clone(&env.running.runtime);
    let http = reqwest::Client::new();
    let base = format!("http://{}", env.running.public_addr);

    // Fiche publique : clés, empreinte recalculable, CORS limité à l'origine configurée.
    let resp = http.get(format!("{base}/v1/identity")).header("origin", ORIGIN).send().await.unwrap();
    assert_eq!(resp.headers()["access-control-allow-origin"], ORIGIN);
    let identity: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    assert_eq!(identity["runtimeId"], rt.keys.runtime_id());
    assert_eq!(runtime_cert::fingerprint_hex(rt.keys.runtime_id(), rt.keys.public()).unwrap(), identity["fingerprint"]);
    let other =
        http.get(format!("{base}/v1/identity")).header("origin", "https://evil.example.com").send().await.unwrap();
    assert!(other.headers().get("access-control-allow-origin").is_none());

    // Défi de possession v2 (D39) vérifié côté client avec les clés publiées.
    assert_eq!(identity["v"], 2);
    let kex = identity["keys"]["kex"].to_string();
    let (request, ss) = ChallengeRequestV2::new(ChallengePurpose::Delegate, ORG, USER, &kex, &mut OsRandom).unwrap();
    let answer: Value = serde_json::from_str(
        &http
            .post(format!("{base}/v1/challenge"))
            .body(request.to_json().to_string())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(answer["v"], 2);
    runtime_cert::verify_challenge_response_v2(
        &request,
        rt.keys.runtime_id(),
        rt.keys.fingerprint_hex(),
        &ss,
        rt.keys.public(),
        answer["mac"].as_str().unwrap(),
        answer["sig"].as_str().unwrap(),
    )
    .expect("défi correct");
    // Défi v1 (app d'avant la P3) : refus explicite, un runtime v2 n'a plus de clés EC.
    let v1 = json!({ "v": 1, "purpose": "delegate", "orgId": ORG, "userId": USER, "nonce": "x", "clientEph": {} });
    let old = http.post(format!("{base}/v1/challenge")).body(v1.to_string()).send().await.unwrap();
    assert_eq!(old.status(), 400);
    let old: Value = serde_json::from_str(&old.text().await.unwrap()).unwrap();
    assert_eq!(old["error"], "challenge_version_unsupported");
    let refused = http.post(format!("{base}/v1/challenge")).body("{}").send().await.unwrap();
    assert_eq!(refused.status(), 400);

    // Appairage, flux, délégations : la bonne est ouverte, l'altérée (AAD ≠) est `unusable`.
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    env.api.with(|st| {
        assert_eq!(st.delegation_status["d-good"], "ok");
        assert_eq!(st.delegation_status["d-bad"], "unusable");
    });
    assert_eq!(rt.org_id().await.as_deref(), Some(ORG));
    authorize(&env).await;

    // Client : hello → ready (idle) → message → queued → évènements du worker.
    let mut ws = connect(&env, SESSION, ORIGIN).await.unwrap();
    let ready = hello(&mut ws, &ticket(&env, json!({}))).await;
    assert_eq!(ready["t"], "ready", "{ready}");
    assert_eq!(ready["mode"], "idle");
    let msg_id = "3c2b1a09-8f7e-4d6c-9b5a-493827161504";
    let ck = SymmetricKey::from_bytes(CK);
    let content = session::encrypt_field(&ck, SESSION, msg_id, &FieldName::Content, "Bonjour", &mut OsRandom).unwrap();
    ws.send(Message::Text(
        json!({ "v": 1, "t": "message", "id": msg_id, "content": content, "createdAt": "2026-11-19T10:00:00.000Z" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    assert_eq!(next_json(&mut ws).await, json!({ "v": 1, "t": "queued", "id": msg_id }));
    let mut texts = Vec::new();
    let mut statuses = Vec::new();
    while statuses.last().map(String::as_str) != Some("idle") {
        let ev = next_json(&mut ws).await;
        assert_eq!(ev["epoch"], 1, "{ev}");
        match ev["t"].as_str().unwrap() {
            "status" => statuses.push(ev["status"].as_str().unwrap().to_owned()),
            "text" => texts.push(ev),
            "usage" | "thinking" => {}
            other => panic!("évènement inattendu {other} : {ev}"),
        }
    }
    assert_eq!(statuses, ["running", "idle"]);
    // Les deltas sont chiffrés par CK avec l'AAD ws:text:<epoch>:<seq> : seul le client les lit.
    assert!(!texts.is_empty(), "delta de texte");
    let clear: String = texts
        .iter()
        .map(|text| {
            session::decrypt_field(
                &ck,
                SESSION,
                text["messageId"].as_str().unwrap(),
                &format!("ws:text:1:{}", text["seq"]),
                text["delta"].as_str().unwrap(),
            )
            .unwrap()
        })
        .collect();
    assert_eq!(clear, expected);

    // Côté API : dépôt durable avant `queued`, historique écrit avec le message consommé, bail rendu.
    wait_until("bail rendu", || env.api.with(|st| st.conversations[SESSION].lease_released)).await;
    env.api.with(|st| {
        let conv = &st.conversations[SESSION];
        assert!(conv.inbox.iter().all(|(_, _, consumed)| *consumed));
        assert_eq!(conv.messages.len(), 2);
        assert_eq!(conv.messages[0]["content"], content);
        let reply = &conv.messages[1];
        let stored = session::decrypt_field(
            &ck,
            SESSION,
            reply["id"].as_str().unwrap(),
            "content",
            reply["content"].as_str().unwrap(),
        );
        assert_eq!(stored.unwrap(), expected);
        assert!(conv.statuses.contains(&"running".to_owned()));
        // Toutes les requêtes du canal sont signées correctement ; les routes de conversation
        // portent l'autorisation de CETTE conversation.
        assert!(st.signature_failures.is_empty(), "{:?}", st.signature_failures);
        assert!(st.auth_failures.is_empty(), "{:?}", st.auth_failures);
        assert!(st.seen.iter().filter(|s| s.path.contains("/conversations/")).all(|s| s.auth.as_deref() == Some(AUTH)));
        assert!(st.seen.iter().any(|s| s.path == "/api/runtime/v1/register"));
        // Aucune clé ni valeur chiffrée dans les corps envoyés hors des routes de conversation.
        assert!(
            st.seen
                .iter()
                .filter(|s| !s.path.contains("/conversations/"))
                .all(|s| !s.body.to_string().contains("gcm1:"))
        );
    });

    // Révocation de la conversation : le client est fermé en 4403.
    env.api.push(json!({ "type": "conversation.revoked", "sessionId": SESSION, "reason": "user_switched" }));
    let closed = next_json(&mut ws).await;
    assert_eq!(closed["closed"], 4403, "{closed}");

    // Arrêt propre ; aucune clé privée du runtime en clair dans le répertoire d'état.
    synco_ai_runtime::app::shutdown(&rt).await;
    assert_no_private_key_on_disk(&env);
}

/// Tous les fichiers sous `dir`, récursivement.
fn all_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(all_files(&path));
        } else {
            out.push(path);
        }
    }
    out
}

fn assert_no_private_key_on_disk(env: &Env) {
    // sig (32), graine kex (64), graine csk (32) : D37.
    let rest = &env.keys_secret[4 + 1 + 36..];
    let privates: Vec<&[u8]> = vec![&rest[..32], &rest[32..96], &rest[96..]];
    assert_eq!(privates[2].len(), 32);
    let mut files = 0;
    for path in all_files(&env.state_dir) {
        let bytes = std::fs::read(path).unwrap();
        files += 1;
        for p in &privates {
            for needle in
                [p.to_vec(), synco_e2ee::encoding::hex(p).into_bytes(), synco_e2ee::encoding::b64u(p).into_bytes()]
            {
                assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_slice()), "clé privée en clair sur disque");
            }
        }
    }
    assert!(files >= 3, "keys.sealed, user-pins.json, authorizations.json");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tickets_et_origine_refuses() {
    let env = setup().await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;

    // Origine non configurée : 403 avant la mise à niveau.
    assert_eq!(connect(&env, SESSION, "https://evil.example.com").await.err(), Some(403));

    let t = now();
    let other_key = SigningKey::from_bytes(&[0x01; 32]);
    let forged = common::sign_ticket(
        &other_key,
        "srt1",
        b"synco-ai-runtime-ticket\0",
        &json!({ "op": "connect", "sub": USER, "org": ORG, "rt": env.running.runtime.keys.runtime_id(), "conv": SESSION, "iat": t, "exp": t + 300 }),
    );
    let gateway_domain = common::sign_ticket(
        &env.api.ticket_key,
        "srt1",
        b"synco-ai-gateway-ticket\0",
        &json!({ "op": "connect", "sub": USER, "org": ORG, "rt": env.running.runtime.keys.runtime_id(), "conv": SESSION, "iat": t, "exp": t + 300 }),
    );
    let cases = [
        (forged, "ticket_invalid"),
        (gateway_domain, "ticket_invalid"),
        (ticket(&env, json!({ "iat": t - 700, "exp": t - 400 })), "ticket_expired"),
        (ticket(&env, json!({ "org": "autreorg" })), "ticket_wrong_org"),
        (ticket(&env, json!({ "rt": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d" })), "ticket_wrong_audience"),
        (ticket(&env, json!({ "conv": "autreconversation" })), "ticket_wrong_conversation"),
        (ticket(&env, json!({ "op": "llm" })), "ticket_wrong_operation"),
    ];
    for (tk, code) in cases {
        let mut ws = connect(&env, SESSION, ORIGIN).await.unwrap();
        let r = hello(&mut ws, &tk).await;
        assert_eq!(r, json!({ "closed": 4401, "reason": code }));
    }
    // Ticket valide d'un autre utilisateur que le propriétaire de l'autorisation : 4403.
    let mut ws = connect(&env, SESSION, ORIGIN).await.unwrap();
    assert_eq!(hello(&mut ws, &ticket(&env, json!({ "sub": BAD_USER }))).await["closed"], 4403);
    // Trame inconnue après hello : 4400.
    let mut ws = connect(&env, SESSION, ORIGIN).await.unwrap();
    assert_eq!(hello(&mut ws, &ticket(&env, json!({}))).await["t"], "ready");
    ws.send(Message::Text(r#"{"v":1,"t":"ping","admin":true}"#.into())).await.unwrap();
    assert_eq!(next_json(&mut ws).await["closed"], 4400);

    // Q13 : `user.revoked { until }` ferme les connexions de l'utilisateur et refuse ses tickets
    // émis avant `until`.
    let mut ws = connect(&env, SESSION, ORIGIN).await.unwrap();
    assert_eq!(hello(&mut ws, &ticket(&env, json!({}))).await["t"], "ready");
    env.api.push(json!({ "type": "user.revoked", "userId": USER, "until": now() + 1 }));
    assert_eq!(next_json(&mut ws).await["closed"], 4403);
    let mut ws = connect(&env, SESSION, ORIGIN).await.unwrap();
    assert_eq!(hello(&mut ws, &ticket(&env, json!({}))).await, json!({ "closed": 4401, "reason": "ticket_revoked" }));

    env.api.with(|st| assert!(st.signature_failures.is_empty(), "{:?}", st.signature_failures));
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desappairage_efface_les_cles_deleguees() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    for _ in 0..100 {
        if rt.state.lock().await.vault.get(USER).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(rt.state.lock().await.vault.get(USER).is_some());
    env.api.with(|st| st.paired = false);
    env.api.push(json!({ "type": "runtime.unpaired" }));
    for _ in 0..100 {
        if rt.org_id().await.is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let st = rt.state.lock().await;
    assert!(st.org_id.is_none());
    assert!(st.vault.users().is_empty(), "clés déléguées effacées");
    assert!(st.auths.get(SESSION).is_none());
    drop(st);
    let identity: Value = serde_json::from_str(
        &reqwest::get(format!("http://{}/v1/identity", env.running.public_addr)).await.unwrap().text().await.unwrap(),
    )
    .unwrap();
    assert_eq!(identity["orgId"], Value::Null, "les mêmes clés, non appairé");
    assert_eq!(identity["runtimeId"], rt.keys.runtime_id());
    synco_ai_runtime::app::shutdown(&rt).await;
}

// ---------------------------------------------------------------------------
// Relais signed_request : réponses > 1 Mio en parties, requêtes en vol bornées
// ---------------------------------------------------------------------------

use runtime_protocol::pipe::{self as wire, Frame, HttpMethod, Reassembly, SignedRequest, SupervisorMsg, WorkerMsg};
use synco_ai_runtime::launcher::{
    BoxFuture, LaunchError, SpawnedWorker, WorkerExit, WorkerLauncher, WorkerProcess, WorkerSpec,
};

#[derive(Debug, Default)]
struct Report {
    big_len: usize,
    statuses: Vec<(u16, Option<String>)>,
    upload_status: u16,
    after: u16,
}

struct Scripted(tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<Report>>>);

struct Task(Option<tokio::task::JoinHandle<()>>);

impl WorkerProcess for Task {
    fn kill(&mut self) {
        if let Some(t) = &self.0 {
            t.abort();
        }
    }
    fn wait(&mut self) -> BoxFuture<'_, WorkerExit> {
        Box::pin(async move {
            match self.0.take() {
                Some(t) => {
                    let _ = t.await;
                    WorkerExit::Exited(0)
                }
                None => WorkerExit::Unknown,
            }
        })
    }
    fn usage(&self) -> Option<synco_ai_runtime::launcher::ResourceUsage> {
        None
    }
    fn pid(&self) -> Option<u32> {
        None
    }
}

async fn read(rd: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>) -> SupervisorMsg {
    loop {
        match wire::read_frame(rd).await.unwrap() {
            Frame::Json(j) => return wire::decode_json(&j).unwrap(),
            Frame::Keys(_) => {}
        }
    }
}

/// Réponse complète d'une requête (parties réassemblées).
async fn response(rd: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>, id: &str) -> (u16, Option<String>, Vec<u8>) {
    let mut buf = Reassembly::default();
    loop {
        if let SupervisorMsg::SignedRequestResponse(r) = read(rd).await {
            assert_eq!(r.id, id, "réponses dans l'ordre d'émission pour ce test");
            buf.push(r.part, &r.body, wire::MAX_RELAY_RESPONSE_BYTES).unwrap();
            if r.last {
                return (r.status, r.error, buf.into_body());
            }
        }
    }
}

async fn script(io: tokio::io::DuplexStream, report: tokio::sync::oneshot::Sender<Report>) {
    let (mut rd, mut wr) = tokio::io::split(io);
    let SupervisorMsg::Init(init) = read(&mut rd).await else { panic!("init attendu") };
    wire::write_json(&mut wr, &WorkerMsg::Ready(wire::ReadyMsg { pid: 1, version: "test".into() })).await.unwrap();
    while !matches!(read(&mut rd).await, SupervisorMsg::Start(_)) {}
    let conv = format!("/api/runtime/v1/conversations/{}", init.session_id);
    let send = |id: &str, method: HttpMethod, path: String, body: Vec<u8>| {
        SignedRequest::split(id, method, &path, &body, true)
    };
    let mut out = Report::default();
    // 1. Réponse de plus de 1 Mio : reçue en parties, le pipe reste ouvert.
    for p in send("big", HttpMethod::Get, conv.clone(), vec![]) {
        wire::write_json(&mut wr, &WorkerMsg::SignedRequest(p)).await.unwrap();
    }
    let (status, _, body) = response(&mut rd, "big").await;
    assert_eq!(status, 200);
    out.big_len = body.len();
    serde_json::from_slice::<Value>(&body).expect("corps réassemblé lisible");
    // 2. Corps de requête de plus de 1 Mio (historique) en parties.
    let messages: Vec<Value> = (0..300).map(|i| json!({ "id": format!("m{i}"), "pad": "x".repeat(8_000) })).collect();
    let transcript = json!({ "leaseEpoch": init.lease_epoch, "baseRev": 0, "messages": messages, "status": "idle",
        "pendingToolCall": null, "consumedInbox": [] });
    let bytes = transcript.to_string().into_bytes();
    assert!(bytes.len() > 2 * 1024 * 1024);
    for p in send("up", HttpMethod::Put, format!("{conv}/transcript"), bytes) {
        wire::write_json(&mut wr, &WorkerMsg::SignedRequest(p)).await.unwrap();
    }
    out.upload_status = response(&mut rd, "up").await.0;
    // 3. Six requêtes lentes d'un coup : 4 en vol au plus, les autres `relay_busy`, sans fermeture.
    for i in 0..6 {
        for p in send(&format!("slow{i}"), HttpMethod::Get, format!("{conv}/tools"), vec![]) {
            wire::write_json(&mut wr, &WorkerMsg::SignedRequest(p)).await.unwrap();
        }
    }
    for _ in 0..6 {
        if let SupervisorMsg::SignedRequestResponse(r) = read(&mut rd).await {
            out.statuses.push((r.status, r.error));
        }
    }
    // 4. Le pipe fonctionne toujours.
    for p in send("after", HttpMethod::Get, format!("{conv}/inbox"), vec![]) {
        wire::write_json(&mut wr, &WorkerMsg::SignedRequest(p)).await.unwrap();
    }
    out.after = response(&mut rd, "after").await.0;
    let _ = report.send(out);
    wire::write_json(&mut wr, &WorkerMsg::Done(wire::DoneMsg { reason: wire::DoneReason::Idle })).await.unwrap();
}

impl WorkerLauncher for Scripted {
    fn spawn(&self, _spec: WorkerSpec) -> BoxFuture<'_, Result<SpawnedWorker, LaunchError>> {
        Box::pin(async move {
            let report = self.0.lock().await.take().ok_or(LaunchError("une seule fois"))?;
            let (ours, theirs) = tokio::io::duplex(1 << 20);
            let task = tokio::spawn(script(theirs, report));
            Ok(SpawnedWorker { io: Box::new(ours), process: Box::new(Task(Some(task))) })
        })
    }
    fn name(&self) -> &'static str {
        "scripted"
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relais_signed_request_borne_et_decoupe() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let env = setup_with(Arc::new(Scripted(tokio::sync::Mutex::new(Some(tx))))).await;
    // Historique de ~3 Mio servi par l'API.
    env.api.with(|st| {
        st.conversations.get_mut(SESSION).unwrap().messages =
            (0..400).map(|i| json!({ "id": format!("m{i}"), "pad": "y".repeat(8_000) })).collect();
    });
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;
    env.api.push(json!({ "type": "conversation.wake", "sessionId": SESSION, "authId": AUTH, "reason": "inbox" }));
    let report = tokio::time::timeout(Duration::from_secs(20), rx).await.expect("rapport du worker").unwrap();
    assert!(report.big_len > 3 * 1024 * 1024, "{}", report.big_len);
    assert_eq!(report.upload_status, 200);
    let busy = report.statuses.iter().filter(|(s, e)| *s == 0 && e.as_deref() == Some("relay_busy")).count();
    let served = report.statuses.iter().filter(|(s, _)| *s == 404).count();
    assert_eq!((served, busy), (4, 2), "{:?}", report.statuses);
    assert_eq!(report.after, 200, "pipe toujours ouvert");
    env.api.with(|st| {
        assert_eq!(st.conversations[SESSION].messages.len(), 300, "corps de requête réassemblé");
        assert!(st.signature_failures.is_empty(), "{:?}", st.signature_failures);
    });
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

// ---------------------------------------------------------------------------
// Relais CDN (L15-cdn, 10 §4.3) : init.cdnRelay, route du worker, fermeture à la révocation de délégation
// ---------------------------------------------------------------------------

/// Lanceur qui annonce un relais CDN : garde la route donnée au worker, l'`init` reçu et les révocations.
#[derive(Default)]
struct CdnProbe {
    specs: std::sync::Mutex<Vec<(Option<synco_ai_runtime::sandbox::cdn_proxy::CdnRoute>, bool)>>,
    revoked: std::sync::Mutex<Vec<String>>,
    relay: bool,
    inits: std::sync::Mutex<Vec<bool>>,
}

/// Lanceur de sonde (type local : `WorkerLauncher` n'est pas implémentable pour `Arc<_>`).
struct CdnLauncher(Arc<CdnProbe>);

impl WorkerLauncher for CdnLauncher {
    fn spawn(&self, spec: WorkerSpec) -> BoxFuture<'_, Result<SpawnedWorker, LaunchError>> {
        Box::pin(async move {
            self.0.specs.lock().unwrap().push((spec.cdn.clone(), spec.llm.is_some()));
            let (ours, theirs) = tokio::io::duplex(1 << 20);
            let me = Arc::clone(&self.0);
            let task = tokio::spawn(async move {
                let (mut rd, _wr) = tokio::io::split(theirs);
                let SupervisorMsg::Init(init) = read(&mut rd).await else { panic!("init attendu") };
                me.inits.lock().unwrap().push(init.cdn_relay);
                // Garde le worker en vie jusqu'à son arrêt.
                std::future::pending::<()>().await;
            });
            Ok(SpawnedWorker { io: Box::new(ours), process: Box::new(Task(Some(task))) })
        })
    }
    fn name(&self) -> &'static str {
        "cdn-probe"
    }
    fn cdn_relay(&self) -> bool {
        self.0.relay
    }
    fn revoke_cdn(&self, user_id: &str) {
        self.0.revoked.lock().unwrap().push(user_id.to_owned());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relais_cdn_route_init_et_revocation_de_delegation() {
    // Lanceur sans relais : aucune route cdn, `cdnRelay` faux.
    let off = Arc::new(CdnProbe::default());
    let env = setup_with(Arc::new(CdnLauncher(Arc::clone(&off)))).await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;
    env.api.push(json!({ "type": "conversation.wake", "sessionId": SESSION, "authId": AUTH, "reason": "inbox" }));
    wait_until("worker lancé sans relais", || off.inits.lock().unwrap().len() == 1).await;
    assert_eq!(off.inits.lock().unwrap().as_slice(), [false]);
    assert!(off.specs.lock().unwrap().iter().all(|(cdn, _)| cdn.is_none()));
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;

    // Lanceur avec relais : `cdnRelay` vrai seulement avec une route LLM (le socket vit à côté de llm.sock) ;
    // route au nom du propriétaire, fenêtre de maxTurnDurationSecs.
    let on = Arc::new(CdnProbe { relay: true, ..CdnProbe::default() });
    let env = setup_with(Arc::new(CdnLauncher(Arc::clone(&on)))).await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;
    env.api.push(json!({ "type": "conversation.wake", "sessionId": SESSION, "authId": AUTH, "reason": "inbox" }));
    wait_until("worker lancé avec relais", || on.inits.lock().unwrap().len() == 1).await;
    let (route, has_llm) = on.specs.lock().unwrap()[0].clone();
    assert_eq!(on.inits.lock().unwrap().as_slice(), [has_llm], "cdnRelay = relais ET route LLM");
    assert_eq!(route.is_some(), has_llm);
    if let Some(r) = route {
        assert_eq!(r.user_id, USER);
        assert!(r.window_secs > 0);
    }
    // Révocation de la délégation : le relais du propriétaire est fermé AVANT l'arrêt des workers.
    assert!(on.revoked.lock().unwrap().is_empty());
    env.api.push(
        json!({ "type": "delegation.revoked", "userId": USER, "delegationId": "d-good", "reason": "user_revoked" }),
    );
    wait_until("relais fermé à la révocation", || on.revoked.lock().unwrap().iter().any(|u| u == USER)).await;
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

// ---------------------------------------------------------------------------
// Une délégation révoquée ne « ressuscite » pas (chargement en cours)
// ---------------------------------------------------------------------------

async fn vault_has(env: &Env, user: &str) -> bool {
    env.running.runtime.state.lock().await.vault.get(user).is_some()
}

/// PC17 : le nom d'affichage de `GET /delegations` est conservé (nettoyé), absent → identifiant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn noms_d_affichage_des_delegants() {
    let env = setup().await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    {
        let st = env.running.runtime.state.lock().await;
        assert_eq!(st.display_names.get(USER).map(String::as_str), Some("Alice  Martin"));
        assert!(!st.display_names.contains_key(BAD_USER), "sans nom : repli sur l'identifiant");
    }
    let base = format!("http://{}", env.running.dashboard_addr.expect("dashboard démarré"));
    let c = reqwest::Client::new();
    let login = c
        .post(format!("{base}/api/login"))
        .header("origin", &base)
        .header("content-type", "application/json")
        .body(json!({ "password": DASH_PW }).to_string())
        .send()
        .await
        .unwrap();
    let cookie = login.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_owned();
    let body = c.get(format!("{base}/api/names")).header("cookie", &cookie).send().await.unwrap().text().await.unwrap();
    let names: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(names["names"][USER], "Alice  Martin");
    assert!(names["names"].get(BAD_USER).is_none());
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

const THREAD: &str = "cm3threadexample000000001";

fn reposes(env: &Env) -> Vec<common::Seen> {
    env.api.with(|st| st.seen.iter().filter(|r| r.path.ends_with("/key-envelope/repose")).cloned().collect())
}

fn reset_frame(thread: &str, user: &str, delegation: &str) -> Value {
    json!({ "type": "thread.envelope_reset", "threadId": thread, "userId": user, "delegationId": delegation })
}

/// Q21 : `thread.envelope_reset`. Chemin nominal (commitment recalculé depuis la clé réelle,
/// signature `rt1` valide, S seule), puis refus silencieux : salon étranger, salon d'un autre
/// utilisateur, délégation inconnue ; rejeu idempotent (pas de boucle) ; refus de l'API définitifs ;
/// délégation inactive (révoquée).
/// 12 §10.3 : réparer = signer `rt1` ; refusé (demande gardée) sous un mandat v1, v2 `plan`, ou v2
/// `auto` avec `autonomy.allowed = false`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reparation_refusee_hors_mandat_autonome() {
    use synco_e2ee::delegation::MandateMode::{Auto, Plan};
    let off = "[autonomy]\nallowed = false";
    for (mandate, extra) in
        [(Mandate::V1, ""), (Mandate::V2(Plan, owner_pin()), ""), (Mandate::V2(Auto, owner_pin()), off)]
    {
        let env =
            setup_hops_mandate(Arc::new(InProcessStubLauncher), 0, None, "http://127.0.0.1:9/v1", 0, mandate, extra)
                .await;
        let rt = Arc::clone(&env.running.runtime);
        wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
        wait_until("flux ouvert", || env.api.with(|st| st.stream_hellos > 0)).await;
        assert!(rt.state.lock().await.created_threads.record(THREAD, USER, "d-good"));
        env.api.push(reset_frame(THREAD, USER, "d-good"));
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(reposes(&env).is_empty(), "aucune enveloppe rt1 signée hors mandat autonome");
        assert_eq!(
            rt.state.lock().await.repairs.items().len(),
            1,
            "la demande attend la réactivation du mode autonome"
        );
        synco_ai_runtime::app::shutdown(&rt).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enveloppe_rt1_reposee_apres_reinitialisation() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    wait_until("flux ouvert", || env.api.with(|st| st.stream_hellos > 0)).await;
    // La clé du salon est dans le coffre de USER, mais le registre ne le connaît pas (salon créé
    // par l'utilisateur, non par ce runtime) : refus, même avec une délégation active.
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    env.api.push(reset_frame("cm3threadetranger00000001", USER, "d-good"));
    wait_until("trames lues", || env.api.with(|st| st.stream_hellos > 0)).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(reposes(&env).is_empty(), "salon absent du registre : rien n'est signé");
    // Salon créé par ce runtime, mais pour un autre utilisateur : refus (clé et délégation de USER
    // pourtant valides).
    {
        let mut st = rt.state.lock().await;
        assert!(st.created_threads.record(THREAD, "cm3userautre0000000000001", "d-autre-user"));
    }
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(reposes(&env).is_empty(), "salon créé pour un autre utilisateur : rien n'est signé");
    // Le runtime a créé ce salon pour USER.
    {
        let mut st = rt.state.lock().await;
        assert!(st.created_threads.record(THREAD, USER, "d-good"));
    }
    // Refusés : autre utilisateur, délégation inconnue (le coffre de USER n'a que `d-good`).
    env.api.push(reset_frame(THREAD, BAD_USER, "d-bad"));
    env.api.push(reset_frame(THREAD, BAD_USER, "d-good"));
    env.api.push(reset_frame(THREAD, USER, "d-autre"));
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(reposes(&env).is_empty(), "délégation inconnue : rien n'est signé");
    // Nominal.
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    wait_until("enveloppe reposée", || !reposes(&env).is_empty()).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let first = reposes(&env);
    assert_eq!(first.len(), 1, "seule la trame légitime a produit un appel : {first:?}");
    assert_eq!(first[0].auth, None, "S seule : pas d'autorisation de session");
    let body = &first[0].body;
    assert_eq!(
        body.as_object().unwrap().keys().map(String::as_str).collect::<std::collections::BTreeSet<_>>(),
        ["commitment", "ctx", "delegationId", "signature", "version"].into_iter().collect()
    );
    assert_eq!(
        (body["delegationId"].as_str(), body["ctx"].as_str(), body["version"].as_u64()),
        (Some("d-good"), Some("thread:cm3threadexample000000001"), Some(1))
    );
    let envelope = synco_e2ee::keys::KeyEnvelopeSignature {
        commitment: body["commitment"].as_str().unwrap().to_owned(),
        signature: body["signature"].as_str().unwrap().to_owned(),
    };
    let csk = rt.keys.public().csk.clone();
    synco_e2ee::keys::verify_rt1_envelope(
        &csk,
        &THREAD_KEY,
        "thread:cm3threadexample000000001",
        1,
        "d-good",
        &envelope,
    )
    .expect("signature rt1 valide, commitment de la vraie clé");

    // Rejeu : un second appel, l'API répond `envelope_exists` ou `updated: 0` ; jamais de boucle.
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    wait_until("rejeu traité", || reposes(&env).len() == 2).await;
    env.api.with(|st| st.repose_override = Some((409, "envelope_exists".into())));
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    wait_until("refus de l'API", || reposes(&env).len() == 3).await;
    env.api.with(|st| st.repose_override = Some((403, "forbidden".into())));
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    wait_until("refus forbidden", || reposes(&env).len() == 4).await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(reposes(&env).len(), 4, "aucun nouvel essai après un refus de l'API");
    assert!(rt.state.lock().await.repose_inflight.is_empty());

    // Délégation inactive (révoquée) : rien n'est signé.
    env.api.push(
        json!({ "type": "delegation.revoked", "userId": USER, "delegationId": "d-good", "reason": "user_revoked" }),
    );
    wait_until_async(&rt, |st| st.vault.get(USER).is_none()).await;
    env.api.with(|st| st.repose_override = None);
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(reposes(&env).len(), 4, "délégation révoquée : pas de signature");
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// Enregistre un salon dans le registre et l'écrit (comme `created_key`).
async fn remember_thread(rt: &Arc<synco_ai_runtime::runtime::Runtime>, thread: &str, user: &str, delegation: &str) {
    let snapshot = {
        let mut st = rt.state.lock().await;
        assert!(st.created_threads.record(thread, user, delegation));
        st.created_threads.snapshot()
    };
    rt.save_created_threads(snapshot).await;
}

fn has_alert(st: &synco_ai_runtime::state::State, code: &str) -> bool {
    st.alerts.iter().any(|(_, c)| *c == code)
}

/// PC33 : un registre dont le MAC est altéré ne fait jamais signer ; alerte au dashboard ; le
/// runtime continue (il enregistre de nouveau, scellé). Contrôle : le même registre intact signe.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registre_altere_ne_fait_rien_signer() {
    let env = setup().await;
    wait_until_async(&env.running.runtime, |st| st.vault.get(USER).is_some()).await;
    remember_thread(&env.running.runtime, THREAD, USER, "d-good").await;
    let file = env.state_dir.join(synco_ai_runtime::created_threads::CREATED_THREADS_FILE);
    assert!(std::fs::read_to_string(&file).unwrap().contains("\"mac\""), "registre scellé");

    // Intact : un redémarrage garde le registre, la réparation est signée.
    let env = restart(env, |_| ()).await;
    wait_until_async(&env.running.runtime, |st| st.vault.get(USER).is_some()).await;
    assert!(!has_alert(&*env.running.runtime.state.lock().await, "created_threads_tampered"));
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    wait_until("enveloppe reposée", || reposes(&env).len() == 1).await;

    // Altéré : le fichier désigne un autre salon (MAC inchangé).
    let env = restart(env, |dir| {
        let f = dir.join(synco_ai_runtime::created_threads::CREATED_THREADS_FILE);
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.contains(THREAD));
        std::fs::write(&f, text.replace(THREAD, "cm3threadinjecte00000001")).unwrap();
    })
    .await;
    wait_until_async(&env.running.runtime, |st| st.vault.get(USER).is_some()).await;
    {
        let st = env.running.runtime.state.lock().await;
        assert!(has_alert(&st, "created_threads_tampered"), "alerte au dashboard");
        assert!(st.created_threads.is_empty(), "registre considéré vide");
    }
    let before = reposes(&env).len();
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    env.api.push(reset_frame("cm3threadinjecte00000001", USER, "d-good"));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(reposes(&env).len(), before, "MAC altéré : rien n'est signé");
    // Le runtime continue de tourner et réenregistre, scellé.
    remember_thread(&env.running.runtime, THREAD, USER, "d-good").await;
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    wait_until("réparation après réenregistrement", || reposes(&env).len() > before).await;
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// PC43 : l'ancien format de L08b (JSON nu, jamais livré) est refusé comme altéré : alerte, registre
/// vide, aucune signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ancien_registre_refuse_comme_altere() {
    let env = setup().await;
    let env = restart(env, |dir| {
        let legacy = json!({ THREAD: { "userId": USER, "delegationId": "d-good" } });
        std::fs::write(dir.join(synco_ai_runtime::created_threads::CREATED_THREADS_FILE), legacy.to_string()).unwrap();
    })
    .await;
    wait_until_async(&env.running.runtime, |st| st.vault.get(USER).is_some()).await;
    {
        let st = env.running.runtime.state.lock().await;
        assert!(has_alert(&st, "created_threads_tampered"), "alerte au dashboard");
        assert!(st.created_threads.is_empty(), "registre vide");
    }
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(reposes(&env).is_empty(), "ancien format : rien n'est signé");
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// PC33, retour en arrière : un registre **valide** (MAC correct) mais scellé pour une autre org est
/// rejeté une fois l'org connue (appairage) : alerte, registre vide, rien n'est signé. Contrôle : le
/// même registre scellé pour l'org courante signe.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registre_scelle_pour_une_autre_org_rejete() {
    for org in ["org-ancienne", ORG] {
        let env = setup().await;
        let env = restart(env, |dir| {
            let keys = seal::load(dir, &backend()).unwrap().unwrap();
            let f = dir.join(synco_ai_runtime::created_threads::CREATED_THREADS_FILE);
            let _ = std::fs::remove_file(&f);
            let mut store = synco_ai_runtime::created_threads::CreatedThreadStore::open(dir, &keys).unwrap();
            store.bind_org(org);
            assert!(store.record(THREAD, USER, "d-good"));
            store.flush().unwrap();
        })
        .await;
        wait_until_async(&env.running.runtime, |st| st.vault.get(USER).is_some()).await;
        let same = org == ORG;
        {
            let st = env.running.runtime.state.lock().await;
            assert_eq!(has_alert(&st, "created_threads_tampered"), !same, "alerte seulement pour une autre org");
            assert_eq!(st.created_threads.is_empty(), !same);
        }
        env.api.push(reset_frame(THREAD, USER, "d-good"));
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(reposes(&env).len(), usize::from(same), "autre org : rien n'est signé");
        synco_ai_runtime::app::shutdown(&env.running.runtime).await;
    }
}

/// Revue L08b (7) : l'oubli en mémoire (org, coffre, autorisations) se fait d'abord et ne dépend pas
/// de l'effacement. Si le registre ne peut pas être effacé, le désappairage le signale (une seule
/// alerte `unpair_erase_failed`, quel que soit le nombre d'essais) et seul l'effacement est retenté.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desappairage_efface_le_registre_ou_echoue() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until_async(&rt, |st| st.vault.get(USER).is_some()).await;
    remember_thread(&rt, THREAD, USER, "d-good").await;
    let file = env.state_dir.join(synco_ai_runtime::created_threads::CREATED_THREADS_FILE);
    let saved = std::fs::read(&file).unwrap();
    // Fichier impossible à supprimer : un dossier non vide à sa place.
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    std::fs::write(file.join("x"), b"x").unwrap();
    assert!(rt.forget_org().await.is_err(), "effacement impossible : l'échec est rapporté");
    {
        let st = rt.state.lock().await;
        assert!(st.vault.get(USER).is_none() && st.org_id.is_none(), "la mémoire est oubliée quand même");
        assert!(st.created_threads.is_empty() && st.repairs.is_empty());
    }
    // Les réessais n'inondent pas l'anneau d'alertes : une seule alerte.
    for _ in 0..250 {
        assert!(rt.erase_state_files().await.is_err());
    }
    {
        let st = rt.state.lock().await;
        let n = st.alerts.iter().filter(|(_, c)| *c == "unpair_erase_failed").count();
        assert_eq!(n, 1, "une seule alerte tant que l'échec persiste");
        assert!(has_alert(&st, "runtime_unpaired"), "les autres alertes ne sont pas chassées de l'anneau");
    }
    std::fs::remove_dir_all(&file).unwrap();
    std::fs::write(&file, saved).unwrap();
    rt.erase_state_files().await.expect("effacement");
    assert!(!file.exists(), "fichier supprimé");
    assert!(!rt.state.lock().await.unpair_erase_alerted, "alerte ré-armée");
    synco_ai_runtime::app::shutdown(&rt).await;
}

fn repairs_file(env: &Env) -> std::path::PathBuf {
    env.state_dir.join(synco_ai_runtime::repair_queue::REPAIRS_FILE)
}

/// PC31 : une trame valide dont la clé du salon n'est pas encore là va dans la file persistante,
/// survit à un redémarrage et est rejouée à l'arrivée de l'entrée (ici : au rechargement de la
/// délégation), avec toutes les vérifications locales.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reparation_en_attente_survit_au_redemarrage_et_est_rejouee() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until_async(&rt, |st| st.vault.get(USER).is_some()).await;
    remember_thread(&rt, THREAD_LATE, USER, "d-good").await;
    // Salon étranger : jamais dans la file.
    env.api.push(reset_frame("cm3threadetranger00000001", USER, "d-good"));
    env.api.push(reset_frame(THREAD_LATE, USER, "d-good"));
    wait_until_async(&rt, |st| st.repairs.len() == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(reposes(&env).is_empty(), "clé absente : rien n'est signé");
    assert_eq!(rt.state.lock().await.repairs.len(), 1, "gardée, pas jetée ; l'étranger n'y est pas");
    wait_until("file écrite", || repairs_file(&env).exists()).await;
    assert!(std::fs::read_to_string(repairs_file(&env)).unwrap().contains("\"mac\""), "file scellée");
    // La clé arrive dans l'API pendant que le runtime est arrêté ; le redémarrage relit la file.
    env.api.with(|st| st.entries.get_mut("d-good").unwrap().push(env.late_entry.clone()));
    let env = restart(env, |_| ()).await;
    wait_until("réparation rejouée après redémarrage", || reposes(&env).len() == 1).await;
    assert_eq!(reposes(&env)[0].body["ctx"], format!("thread:{THREAD_LATE}"));
    wait_until_async(&env.running.runtime, |st| st.repairs.is_empty()).await;
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// PC31, garde de `try_repair` : la file scellée relue du disque (valide) contient (salon,
/// utilisateur, d-good), mais le registre est ensuite altéré, ou l'entrée en est retirée. La file ne
/// signe jamais seule : au redémarrage, `try_repair` refait le contrôle du registre, la clé est
/// pourtant disponible dans l'API, et aucun appel à `repose` n'a lieu.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_valide_mais_registre_altere_ou_sans_entree_ne_signe_pas() {
    for tamper in [true, false] {
        let env = setup().await;
        let rt = Arc::clone(&env.running.runtime);
        wait_until_async(&rt, |st| st.vault.get(USER).is_some()).await;
        remember_thread(&rt, THREAD_LATE, USER, "d-good").await;
        env.api.push(reset_frame(THREAD_LATE, USER, "d-good"));
        wait_until_async(&rt, |st| st.repairs.len() == 1).await;
        wait_until("file écrite", || repairs_file(&env).exists()).await;
        // La clé est servie par l'API : sans la garde, le rejeu signerait.
        env.api.with(|st| st.entries.get_mut("d-good").unwrap().push(env.late_entry.clone()));
        let env = restart(env, |dir| {
            let f = dir.join(synco_ai_runtime::created_threads::CREATED_THREADS_FILE);
            if tamper {
                let text = std::fs::read_to_string(&f).unwrap();
                assert!(text.contains(THREAD_LATE));
                std::fs::write(&f, text.replace(THREAD_LATE, "cm3threadinjecte00000001")).unwrap();
            } else {
                // Entrée retirée : registre vide, mais valide (scellé).
                std::fs::remove_file(&f).unwrap();
            }
        })
        .await;
        wait_until_async(&env.running.runtime, |st| st.vault.get(USER).is_some() && st.repairs.is_empty()).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(reposes(&env).is_empty(), "registre sans l'entrée (altéré : {tamper}) : rien n'est signé");
        let st = env.running.runtime.state.lock().await;
        assert_eq!(has_alert(&st, "created_threads_tampered"), tamper);
        drop(st);
        synco_ai_runtime::app::shutdown(&env.running.runtime).await;
    }
}

/// PC31 : `delegationId` est libre dans les trames. 10 000 demandes aux délégations inventées pour un
/// même salon ne remplissent pas la file (une entrée par salon et utilisateur, la dernière gagne), et
/// une délégation inventée est abandonnée au lieu d'attendre : la vraie réparation passe.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_non_saturable_par_des_delegations_inventees() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until_async(&rt, |st| st.vault.get(USER).is_some()).await;
    remember_thread(&rt, THREAD, USER, "d-good").await;
    for i in 0..10_000 {
        let _ = rt.submit_repair(THREAD, USER, &format!("d-faux{i}")).await;
    }
    {
        let st = rt.state.lock().await;
        assert!(st.repairs.len() <= 1, "une seule entrée pour ce salon : {}", st.repairs.len());
        assert!(!has_alert(&st, "envelope_repairs_full"), "file pas pleine");
    }
    wait_until_async(&rt, |st| st.repairs.is_empty()).await;
    assert!(reposes(&env).is_empty(), "une délégation inventée ne signe rien");
    // Autre salon, délégation inventée, puis la vraie : la dernière reçue gagne, la réparation passe.
    let _ = rt.submit_repair(THREAD, USER, "d-faux-encore").await;
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    wait_until("vraie réparation", || reposes(&env).len() == 1).await;
    assert_eq!(reposes(&env)[0].body["delegationId"], "d-good");
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// PC31 : la clé arrive pendant que le runtime tourne (`delegation.entries_added`) : rejeu immédiat.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reparation_rejouee_a_l_arrivee_de_l_entree() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until_async(&rt, |st| st.vault.get(USER).is_some()).await;
    remember_thread(&rt, THREAD_LATE, USER, "d-good").await;
    env.api.push(reset_frame(THREAD_LATE, USER, "d-good"));
    wait_until_async(&rt, |st| st.repairs.len() == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(reposes(&env).is_empty());
    env.api.with(|st| st.entries.get_mut("d-good").unwrap().push(env.late_entry.clone()));
    env.api.push(json!({ "type": "delegation.entries_added", "delegationId": "d-good", "after": "e2" }));
    wait_until("rejeu à l'arrivée de l'entrée", || reposes(&env).len() == 1).await;
    wait_until_async(&rt, |st| st.repairs.is_empty()).await;
    // Refus définitif de l'API : l'entrée est retirée, pas de boucle.
    remember_thread(&rt, THREAD, USER, "d-good").await;
    env.api.with(|st| st.repose_override = Some((403, "forbidden".into())));
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    wait_until("refus", || reposes(&env).len() == 2).await;
    wait_until_async(&rt, |st| st.repairs.is_empty()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(reposes(&env).len(), 2, "refus définitif : plus d'essai");
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// PC31 : relecture `GET …/envelope-resets` (mock : L03f en cours) à chaque reconnexion, paginée ;
/// chaque item repasse par les vérifications locales : un salon absent du registre, ou d'un autre
/// utilisateur, n'est **pas** signé, quoi que dise l'API.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relecture_api_paginee_et_verifiee_localement() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until_async(&rt, |st| st.vault.get(USER).is_some()).await;
    remember_thread(&rt, THREAD, USER, "d-good").await;
    // La relecture de la première connexion (setup) part après `vault.get(USER)` : on attend sa
    // requête avant de vider le compteur, sinon elle s'y glisse et décale `requests[1]`.
    wait_until("première relecture faite", || env.api.with(|st| !st.resets_requests.is_empty())).await;
    let item = |t: &str, u: &str, d: &str| json!({ "threadId": t, "userId": u, "delegationId": d, "resetAt": "2026-11-21T10:00:00.000Z" });
    env.api.with(|st| {
        st.resets_page = 1;
        st.resets = vec![
            item("cm3threadetranger00000001", USER, "d-good"),
            item(THREAD, BAD_USER, "d-good"),
            item(&burst_thread(0), USER, "d-good"),
            item(THREAD, USER, "d-good"),
        ];
        st.resets_requests.clear();
    });
    let env = restart(env, |_| ()).await;
    wait_until("quatre pages relues", || env.api.with(|st| st.resets_requests.len() >= 4)).await;
    wait_until("réparation légitime", || reposes(&env).len() == 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let calls = reposes(&env);
    assert_eq!(calls.len(), 1, "seul le salon du registre est signé : {calls:?}");
    assert!(calls[0].path.contains(THREAD));
    let requests = env.api.with(|st| st.resets_requests.clone());
    assert!(requests[0].contains("limit=") && !requests[0].contains("cursor="), "{requests:?}");
    assert!(
        requests[1].contains("cursor=1") && requests[2].contains("cursor=2"),
        "pagination par curseur : {requests:?}"
    );
    assert!(
        env.running.runtime.state.lock().await.repairs.is_empty(),
        "les items étrangers n'entrent pas dans la file"
    );
    // Route absente (L03f pas déployée) : la reconnexion se passe sans bruit ni signature.
    env.api.with(|st| st.resets_fail = Some(404));
    let env = restart(env, |_| ()).await;
    wait_until_async(&env.running.runtime, |st| st.vault.get(USER).is_some()).await;
    assert_eq!(reposes(&env).len(), 1);
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// PC31 : une page vide avec un `nextCursor` non nul est suivie jusqu'au curseur nul.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relecture_api_suit_les_pages_vides_jusqu_au_curseur_nul() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until_async(&rt, |st| st.vault.get(USER).is_some()).await;
    remember_thread(&rt, THREAD, USER, "d-good").await;
    env.api.with(|st| {
        st.resets_empty = 3;
        st.resets = vec![json!({ "threadId": THREAD, "userId": USER, "delegationId": "d-good", "resetAt": "2026-11-21T10:00:00.000Z" })];
        st.resets_requests.clear();
    });
    let env = restart(env, |_| ()).await;
    wait_until("enveloppe reposée après trois pages vides", || reposes(&env).len() == 1).await;
    let requests = env.api.with(|st| st.resets_requests.clone());
    assert_eq!(requests.len(), 4, "3 pages vides, puis la page des items (curseur nul) : {requests:?}");
    assert!(requests[3].contains("cursor=e3"), "{requests:?}");
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// PC31 : la relecture API ne s'arrête pas au plafond des items **vus** mais à celui des items
/// **entrés dans la file** : plus de `MAX_REPAIRS` items refusés localement (salons étrangers) ne
/// cachent pas la vraie réparation qui les suit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relecture_api_non_bloquee_par_les_items_refuses() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until_async(&rt, |st| st.vault.get(USER).is_some()).await;
    remember_thread(&rt, THREAD, USER, "d-good").await;
    let item = |t: &str| json!({ "threadId": t, "userId": USER, "delegationId": "d-good", "resetAt": "2026-11-21T10:00:00.000Z" });
    let foreign = synco_ai_runtime::repair_queue::MAX_REPAIRS + 200;
    env.api.with(|st| {
        st.resets_page = 500;
        st.resets = (0..foreign).map(|i| item(&format!("cm3threadetranger{i:09}"))).collect();
        st.resets.push(item(THREAD));
        st.resets_requests.clear();
    });
    let env = restart(env, |_| ()).await;
    wait_until("enveloppe reposée malgré les items refusés qui précèdent", || reposes(&env).len() == 1).await;
    assert!(reposes(&env)[0].path.contains(THREAD));
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// Revue L08b (4) : une rafale de trames ne lance pas une tâche par trame. Cent soixante trames
/// (doublons et salons étrangers compris) : au plus `REPAIR_CONCURRENCY` appels de front, la file
/// ne grossit que des demandes valides, et toutes les réparations valides aboutissent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rafale_de_trames_bornee() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until_async(&rt, |st| st.vault.get(USER).is_some()).await;
    for i in 0..BURST {
        remember_thread(&rt, &burst_thread(i), USER, "d-good").await;
    }
    env.api.with(|st| st.repose_delay_ms = 150);
    for round in 0..10 {
        for i in 0..BURST {
            env.api.push(reset_frame(&burst_thread(i), USER, "d-good"));
        }
        for i in 0..4 {
            env.api.push(reset_frame(&format!("cm3threadetranger{round:02}{i:06}"), USER, "d-good"));
        }
    }
    wait_until("toutes les réparations valides faites", || env.api.with(|st| st.reposed.len() == BURST)).await;
    wait_until_async(&rt, |st| st.repairs.is_empty()).await;
    let max = env.api.with(|st| st.repose_max_in_flight);
    assert!(max >= 1, "l'API a été appelée");
    assert!(
        usize::try_from(max).unwrap() <= synco_ai_runtime::repairs::REPAIR_CONCURRENCY,
        "au plus {} appels de front, observé {max}",
        synco_ai_runtime::repairs::REPAIR_CONCURRENCY
    );
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// Revue L08b (2) : réparation avec une délégation **renouvelée** (`delegationId` de la trame ≠
/// délégation du `creatorId` du salon). L'enveloppe est signée avec la délégation de la trame, la
/// signature est déterministe (RFC 6979), et le vecteur est relu par `verifyRt1Envelope` de
/// synco_app (`crates/worker/tests/ts/read-from-worker.ts`). Régénération :
/// `L08C_WRITE_FIXTURES=1 cargo test -p synco-ai-runtime --test integration delegation_renouvelee`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reparation_avec_delegation_renouvelee() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until_async(&rt, |st| st.vault.get(USER).is_some()).await;
    // Salon créé avec l'ancienne délégation `d-creatrice` ; la délégation courante est `d-good`.
    remember_thread(&rt, THREAD, USER, "d-creatrice").await;
    env.api.push(reset_frame(THREAD, USER, "d-good"));
    wait_until("enveloppe reposée", || reposes(&env).len() == 1).await;
    let body = reposes(&env)[0].body.clone();
    let ctx = format!("thread:{THREAD}");
    let envelope = synco_e2ee::keys::KeyEnvelopeSignature {
        commitment: body["commitment"].as_str().unwrap().to_owned(),
        signature: body["signature"].as_str().unwrap().to_owned(),
    };
    let csk = rt.keys.public().csk.clone();
    assert_eq!(body["delegationId"], "d-good");
    synco_e2ee::keys::verify_rt1_envelope(&csk, &THREAD_KEY, &ctx, 1, "d-good", &envelope)
        .expect("délégation de la trame");
    assert!(
        synco_e2ee::keys::verify_rt1_envelope(&csk, &THREAD_KEY, &ctx, 1, "d-creatrice", &envelope).is_err(),
        "l'enveloppe ne vaut pas pour la délégation du créateur"
    );
    // ML-DSA « hedged » (D24) : une nouvelle signature diffère mais reste valide. L'API répond alors
    // `envelope_exists` à un rejeu (au lieu de `updated: 0`), refus définitif qui retire l'entrée :
    // l'enveloppe est déjà posée.
    let again =
        synco_e2ee::keys::sign_rt1_envelope_pq(rt.keys.csk(), &THREAD_KEY, &ctx, 1, "d-good", &mut OsRandom).unwrap();
    assert_eq!(again.commitment, envelope.commitment);
    assert_ne!(again.signature, envelope.signature);
    synco_e2ee::keys::verify_rt1_envelope(&csk, &THREAD_KEY, &ctx, 1, "d-good", &again).unwrap();
    if std::env::var_os("L08C_WRITE_FIXTURES").is_some() {
        let fixture = json!({
            "description": "Réparation d'enveloppe rt1 avec délégation renouvelée (produit par le superviseur, relu par verifyRt1Envelope de synco_app).",
            "thread": {
                "threadId": THREAD, "ctx": ctx, "version": 1,
                "commitment": envelope.commitment, "signature": envelope.signature,
                "delegationId": "d-good", "creatorDelegationId": "d-creatrice",
                "keyHex": synco_e2ee::encoding::hex(&THREAD_KEY),
                "cskPublic": serde_json::from_str::<Value>(&csk.canonical()).unwrap(),
            },
        });
        std::fs::write(
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/repose-delegation-renouvelee.json"),
            serde_json::to_string_pretty(&fixture).unwrap() + "\n",
        )
        .unwrap();
    }
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// Le vecteur croisé (relu par le TS de synco_app) reste valide côté Rust.
#[test]
fn vecteur_croise_delegation_renouvelee_relu_par_rust() {
    let f: Value = serde_json::from_str(include_str!("fixtures/repose-delegation-renouvelee.json")).unwrap();
    let t = &f["thread"];
    // Fixture d'un runtime v1 (csk EC) ou v2 (csk ML-DSA-87, D42) : l'algorithme suit la clé.
    let csk_text = t["cskPublic"].to_string();
    let csk = synco_e2ee::ec::EcPublicKey::from_canonical(&csk_text)
        .map(RuntimeCsk::Ec)
        .or_else(|_| RuntimeCsk::ml_dsa87(&csk_text))
        .unwrap();
    let key = synco_e2ee::encoding::from_hex(t["keyHex"].as_str().unwrap()).unwrap();
    let envelope = synco_e2ee::keys::KeyEnvelopeSignature {
        commitment: t["commitment"].as_str().unwrap().to_owned(),
        signature: t["signature"].as_str().unwrap().to_owned(),
    };
    let ctx = t["ctx"].as_str().unwrap();
    synco_e2ee::keys::verify_rt1_envelope(&csk, &key, ctx, 1, t["delegationId"].as_str().unwrap(), &envelope).unwrap();
    assert!(
        synco_e2ee::keys::verify_rt1_envelope(
            &csk,
            &key,
            ctx,
            1,
            t["creatorDelegationId"].as_str().unwrap(),
            &envelope
        )
        .is_err()
    );
}

/// Scénario A : `delegation.revoked` arrive pendant le chargement des entrées.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_pendant_le_chargement() {
    let env = setup_full(Arc::new(InProcessStubLauncher), 800).await;
    wait_until("entrées demandées", || env.api.with(|st| st.entries_requested > 0)).await;
    env.api.push(
        json!({ "type": "delegation.revoked", "userId": USER, "delegationId": "d-good", "reason": "user_revoked" }),
    );
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(!vault_has(&env, USER).await, "délégation révoquée réinstallée");
    // Et elle n'est pas rouverte par une relecture ultérieure.
    env.running.runtime.load_delegations().await.unwrap();
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    assert!(!vault_has(&env, USER).await);
    env.api
        .with(|st| assert!(!st.delegation_status.contains_key("d-good"), "aucun statut pour une délégation révoquée"));
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// Scénario B : désappairage pendant le chargement des entrées.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desappairage_pendant_le_chargement() {
    let env = setup_full(Arc::new(InProcessStubLauncher), 800).await;
    wait_until("entrées demandées", || env.api.with(|st| st.entries_requested > 0)).await;
    env.api.with(|st| st.paired = false);
    env.api.push(json!({ "type": "runtime.unpaired" }));
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let st = env.running.runtime.state.lock().await;
    assert!(st.org_id.is_none());
    assert!(st.vault.users().is_empty(), "clés installées après le désappairage");
    drop(st);
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// Connexions sans `hello` : au plus 8 par adresse, puis 429 avant la mise à niveau ; une place se
/// libère quand une connexion inoccupée est fermée (délai du `hello`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connexions_non_authentifiees_bornees() {
    let env = setup().await;
    let mut idle = Vec::new();
    for _ in 0..synco_ai_runtime::server::MAX_UNAUTHENTICATED_PER_IP {
        idle.push(connect(&env, SESSION, ORIGIN).await.unwrap());
    }
    assert_eq!(connect(&env, SESSION, ORIGIN).await.err(), Some(429));
    // Délai du hello écoulé : fermées en 4408, les places sont rendues.
    let closed = next_json(&mut idle[0]).await;
    assert_eq!(closed["closed"], 4408, "{closed}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(connect(&env, SESSION, ORIGIN).await.is_ok());
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// Un `hello` du flux qui annonce une autre org que celle du certificat ferme le flux.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flux_d_une_autre_org_ferme() {
    let env = setup().await;
    wait_until("flux ouvert", || env.api.with(|st| st.stream_hellos > 0)).await;
    env.api.with(|st| st.hello_org = Some("autreorg".into()));
    env.api.push(json!({ "type": "__close__" }));
    let rt = Arc::clone(&env.running.runtime);
    let mut seen = false;
    for _ in 0..100 {
        if rt.state.lock().await.alerts.iter().any(|(_, c)| *c == "stream_org_mismatch") {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(seen, "alerte stream_org_mismatch attendue");
    // Le flux ne reste pas ouvert : une nouvelle tentative suit, refermée à son tour.
    wait_until("reconnexions", || env.api.with(|st| st.stream_hellos >= 3)).await;
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// authorizations.json : purge sur `user.revoked` et `delegation.revoked`, réconciliation avec
/// l'API à la reconnexion du flux.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn autorisations_purgees_et_reconciliees() {
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;
    // Réconciliation : l'API ne reconnaît plus l'autorisation (403 auth_invalid).
    env.api.with(|st| st.conversations.get_mut(SESSION).unwrap().auth_id = "autre-autorisation".into());
    env.api.push(json!({ "type": "__close__" }));
    let mut gone = false;
    for _ in 0..100 {
        if rt.state.lock().await.auths.get(SESSION).is_none() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(gone, "autorisation retirée à la réconciliation");
    // Purge sur user.revoked.
    env.api.with(|st| st.conversations.get_mut(SESSION).unwrap().auth_id = AUTH.into());
    authorize(&env).await;
    env.api.push(json!({ "type": "user.revoked", "userId": USER, "until": now() }));
    wait_until_async(&rt, |st| st.auths.get(SESSION).is_none()).await;
    // Purge sur delegation.revoked.
    authorize(&env).await;
    env.api.push(
        json!({ "type": "delegation.revoked", "userId": USER, "delegationId": "d-good", "reason": "user_revoked" }),
    );
    wait_until_async(&rt, |st| st.auths.get(SESSION).is_none() && st.vault.get(USER).is_none()).await;
    let persisted = std::fs::read_to_string(env.state_dir.join("authorizations.json")).unwrap();
    assert!(!persisted.contains(AUTH), "fichier purgé");
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// Q18 : un seul `GET /authorizations?state=active` (paginé), plus un appel par conversation ; une
/// autorisation absente est retirée, une erreur de l'API garde tout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconciliation_par_la_liste_des_autorisations_actives() {
    const S2: &str = "1f0e0d0c-0b0a-4908-8706-050403020100";
    const S3: &str = "2f0e0d0c-0b0a-4908-8706-050403020100";
    const A2: &str = "ae8d7c6b-5a49-4382-9170-6f5e4d3c2b1a";
    const A3: &str = "be8d7c6b-5a49-4382-9170-6f5e4d3c2b1a";
    let env = setup().await;
    let rt = Arc::clone(&env.running.runtime);
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    env.api.with(|st| {
        st.authorizations_page = 1;
        st.conversations.insert(S2.into(), common::Conversation { auth_id: A2.into(), ..Default::default() });
        st.conversations.insert(S3.into(), common::Conversation { auth_id: A3.into(), ..Default::default() });
    });
    for (s, a) in [(SESSION, AUTH), (S2, A2), (S3, A3)] {
        rt.remember_authorization(s, USER, a).await;
    }
    // Panne de l'API : rien n'est retiré.
    env.api.with(|st| st.authorizations_fail = Some(500));
    rt.reconcile_authorizations().await;
    assert_eq!(rt.state.lock().await.auths.entries().len(), 3, "erreur : on garde");
    // S2 n'est plus dans la liste (révoquée) ; la liste est paginée (1 par page).
    env.api.with(|st| {
        st.authorizations_fail = None;
        st.authorizations_omitted = vec![S2.into()];
        st.seen.clear();
    });
    rt.reconcile_authorizations().await;
    {
        let st = rt.state.lock().await;
        assert!(st.auths.get(S2).is_none(), "autorisation absente = révoquée");
        assert!(st.auths.get(SESSION).is_some() && st.auths.get(S3).is_some());
    }
    env.api.with(|st| {
        let pages = st.seen.iter().filter(|r| r.path.contains("/authorizations?state=active")).count();
        assert_eq!(pages, 2, "deux pages de 1 sur 2 autorisations actives");
        assert!(
            st.seen.iter().all(|r| !r.path.contains("/conversations/")),
            "plus d'appel par conversation : {:?}",
            st.seen.iter().map(|r| r.path.clone()).collect::<Vec<_>>()
        );
    });
    synco_ai_runtime::app::shutdown(&rt).await;
}

async fn wait_until_async(
    rt: &Arc<synco_ai_runtime::runtime::Runtime>,
    f: impl Fn(&synco_ai_runtime::state::State) -> bool,
) {
    for _ in 0..100 {
        if f(&*rt.state.lock().await) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("délai dépassé");
}

fn policy(default_provider: &str, gateway_url: Option<&str>) -> Value {
    json!({
        "v": 1, "orgId": ORG, "defaultProvider": default_provider, "reasoningEffort": "medium",
        "providers": [{ "id": default_provider, "modelId": "m", "gatewayUrl": gateway_url }],
        "runtime": { "enabled": true, "maxDelegationDays": 7, "toolPolicy": {},
            "limits": { "maxStepsPerTurn": 10, "maxTokensPerConversation": 1000, "maxTokensPerTurn": 500,
                "maxTurnDurationSecs": 60, "maxOutputTokensPerCall": 100 } }
    })
}

/// B1 : un fournisseur absent de la configuration du runtime (ici `mistral`, un identifiant inconnu,
/// ou une passerelle dont l'URL de la politique vise une adresse de métadonnées) n'obtient ni
/// worker ni clé : la conversation passe en `failed` (`provider_not_configured`, Q30) et le bail est rendu.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fournisseur_non_configure_refuse() {
    for p in [
        policy("mistral", None),
        policy("evil", Some("https://gw.example.com")),
        policy("gateway", Some("https://169.254.169.254")),
    ] {
        let env = setup_policy(Arc::new(InProcessStubLauncher), 0, Some(p.clone())).await;
        wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
        authorize(&env).await;
        let mut ws = connect(&env, SESSION, ORIGIN).await.unwrap();
        let ready = hello(&mut ws, &ticket(&env, json!({}))).await;
        assert_eq!(ready["t"], "ready", "{ready}");
        let msg_id = "3c2b1a09-8f7e-4d6c-9b5a-493827161504";
        let content = session::encrypt_field(
            &SymmetricKey::from_bytes(CK),
            SESSION,
            msg_id,
            &FieldName::Content,
            "x",
            &mut OsRandom,
        )
        .unwrap();
        ws.send(Message::Text(
            json!({ "v": 1, "t": "message", "id": msg_id, "content": content, "createdAt": "2026-11-19T10:00:00.000Z" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        // Le bail est libéré par une requête distincte, après l'écriture de l'état `failed` : attendre les deux.
        wait_until("conversation en échec et bail libéré", || {
            env.api.with(|st| {
                let c = &st.conversations[SESSION];
                c.statuses.iter().any(|s| s == "failed") && c.lease_released
            })
        })
        .await;
        env.api.with(|st| {
            let c = &st.conversations[SESSION];
            assert_eq!(c.errors, vec!["provider_not_configured".to_owned()], "{p}");
            assert!(!c.statuses.iter().any(|s| s == "running"), "aucun worker lancé : {p}");
            assert!(c.lease_released);
        });
        synco_ai_runtime::app::shutdown(&env.running.runtime).await;
    }
}

// ---------------------------------------------------------------------------
// created_key (L07) : le vrai code du superviseur contre un worker scripté
// ---------------------------------------------------------------------------

type ScriptFn = Arc<dyn Fn(usize, tokio::io::DuplexStream) -> BoxFuture<'static, ()> + Send + Sync>;

/// Lanceur dont chaque lancement exécute `script(rang, pipe)`.
struct ScriptedEach {
    script: ScriptFn,
    n: std::sync::atomic::AtomicUsize,
}

impl WorkerLauncher for ScriptedEach {
    fn spawn(&self, _spec: WorkerSpec) -> BoxFuture<'_, Result<SpawnedWorker, LaunchError>> {
        Box::pin(async move {
            let i = self.n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (ours, theirs) = tokio::io::duplex(1 << 20);
            let task = tokio::spawn((self.script)(i, theirs));
            Ok(SpawnedWorker { io: Box::new(ours), process: Box::new(Task(Some(task))) })
        })
    }
    fn name(&self) -> &'static str {
        "scripted-each"
    }
}

type Rd = tokio::io::ReadHalf<tokio::io::DuplexStream>;
type Wr = tokio::io::WriteHalf<tokio::io::DuplexStream>;

async fn handshake(rd: &mut Rd, wr: &mut Wr) -> wire::Init {
    let SupervisorMsg::Init(init) = read(rd).await else { panic!("init attendu") };
    wire::write_json(wr, &WorkerMsg::Ready(wire::ReadyMsg { pid: 1, version: "test".into() })).await.unwrap();
    while !matches!(read(rd).await, SupervisorMsg::Start(_)) {}
    *init
}

/// `POST /e2ee/threads` relayé : id du salon créé.
async fn create_thread(rd: &mut Rd, wr: &mut Wr, id: &str) -> String {
    for p in SignedRequest::split(id, HttpMethod::Post, "/api/runtime/v1/e2ee/threads", br#"{"name":"t"}"#, true) {
        wire::write_json(wr, &WorkerMsg::SignedRequest(p)).await.unwrap();
    }
    let (status, _, body) = response(rd, id).await;
    assert_eq!(status, 201);
    serde_json::from_slice::<Value>(&body).unwrap()["id"].as_str().unwrap().to_owned()
}

async fn created_key(rd: &mut Rd, wr: &mut Wr, thread: &str, key: [u8; 32]) -> wire::CreatedKeyMsg {
    let frame = wire::KeyFrame {
        op: wire::KeyOp::Add,
        entries: vec![wire::KeyEntry {
            kind: wire::KeyKind::Thread,
            reference: thread.into(),
            version: 1,
            key: Zeroizing::new(key.to_vec()),
        }],
    };
    wire::write_keys(wr, &frame.encode().unwrap()).await.unwrap();
    loop {
        if let SupervisorMsg::CreatedKey(c) = read(rd).await {
            return c;
        }
    }
}

#[derive(Default)]
struct CreatedReport {
    first: Vec<(String, [u8; 32], wire::CreatedKeyMsg)>,
    /// Le worker a pu continuer après la trame interdite (ne doit jamais arriver).
    survived: bool,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn created_key_reserve_aux_salons_crees_par_ce_worker() {
    let report = Arc::new(std::sync::Mutex::new(CreatedReport::default()));
    let (remove_tx, mut remove_rx) = tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<()>>(1);
    let (r2, remove_tx) = (Arc::clone(&report), Arc::new(remove_tx));
    let script: ScriptFn = Arc::new(move |i, io| {
        let report = Arc::clone(&r2);
        let remove_tx = Arc::clone(&remove_tx);
        Box::pin(async move {
            let (mut rd, mut wr) = tokio::io::split(io);
            handshake(&mut rd, &mut wr).await;
            let push =
                |t: &str, k: [u8; 32], c: wire::CreatedKeyMsg| report.lock().unwrap().first.push((t.to_owned(), k, c));
            if i == 0 {
                // a. Salon jamais créé par ce worker.
                let c = created_key(&mut rd, &mut wr, "cm3threadautre0000000001", [1; 32]).await;
                push("autre", [1; 32], c);
                // b. Salon créé (2xx relayé) : enveloppe signée.
                let t1 = create_thread(&mut rd, &mut wr, "c1").await;
                let c = created_key(&mut rd, &mut wr, &t1, [2; 32]).await;
                push(&t1, [2; 32], c);
                // c. Une seule clé par salon.
                let c = created_key(&mut rd, &mut wr, &t1, [3; 32]).await;
                push("deuxieme", [3; 32], c);
                // d. Plafond : 32 clés au plus par worker.
                for n in 0..32u8 {
                    let t = create_thread(&mut rd, &mut wr, &format!("p{n}")).await;
                    let c = created_key(&mut rd, &mut wr, &t, [n; 32]).await;
                    push(&format!("plafond{n}"), [n; 32], c);
                }
                wire::write_json(&mut wr, &WorkerMsg::Done(wire::DoneMsg { reason: wire::DoneReason::Idle }))
                    .await
                    .unwrap();
            } else {
                // e. Délégation retirée entre la création et la clé.
                let t = create_thread(&mut rd, &mut wr, "d1").await;
                let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
                remove_tx.send(ack_tx).await.unwrap();
                ack_rx.await.unwrap();
                let c = created_key(&mut rd, &mut wr, &t, [9; 32]).await;
                push("delegation", [9; 32], c);
                // Le refus n'a pas consommé le salon : un second essai donne le même refus (et non
                // `created_key_unknown_thread`).
                let c = created_key(&mut rd, &mut wr, &t, [9; 32]).await;
                push("delegation2", [9; 32], c);
                // f. Trame de clés non admissible (espace) : le worker est tué.
                let bad = wire::KeyFrame {
                    op: wire::KeyOp::Add,
                    entries: vec![wire::KeyEntry {
                        kind: wire::KeyKind::Space,
                        reference: "s1".into(),
                        version: 1,
                        key: Zeroizing::new(vec![1; 32]),
                    }],
                };
                wire::write_keys(&mut wr, &bad.encode().unwrap()).await.unwrap();
                // Tué : cette tâche est interrompue avant d'obtenir une réponse.
                let next = tokio::time::timeout(Duration::from_secs(3), create_thread(&mut rd, &mut wr, "apres")).await;
                if next.is_ok() {
                    report.lock().unwrap().survived = true;
                }
            }
        })
    });
    let launcher = ScriptedEach { script, n: Default::default() };
    let env = setup_hops_mandate(
        Arc::new(launcher),
        0,
        None,
        "http://127.0.0.1:9/v1",
        0,
        Mandate::V2(delegation::MandateMode::Auto, owner_pin()),
        "",
    )
    .await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;
    let rt = Arc::clone(&env.running.runtime);
    env.api.push(json!({ "type": "conversation.wake", "sessionId": SESSION, "authId": AUTH, "reason": "inbox" }));
    wait_until("premier worker", || report.lock().unwrap().first.len() == 35).await;
    for _ in 0..100 {
        if rt.state.lock().await.convs.get(SESSION).is_some_and(|c| !c.worker.is_active()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    {
        let r = report.lock().unwrap();
        assert_eq!(r.first[0].2.error.as_deref(), Some("created_key_unknown_thread"));
        let (t1, k1, ok) = &r.first[1];
        let env1 = ok.envelope.as_ref().expect("enveloppe");
        let sig = synco_e2ee::keys::KeyEnvelopeSignature {
            commitment: env1.commitment.clone(),
            signature: env1.signature.clone(),
        };
        synco_e2ee::keys::verify_rt1_envelope(&rt.keys.public().csk, k1, &format!("thread:{t1}"), 1, "d-good", &sig)
            .expect("rt1 signée par la csk du runtime, délégation du propriétaire");
        assert_eq!(env1.delegation_id, "d-good");
        assert_eq!(r.first[2].2.error.as_deref(), Some("created_key_unknown_thread"), "une seule clé par salon");
        let ok_count = r.first[3..].iter().filter(|(_, _, c)| c.envelope.is_some()).count();
        assert_eq!(ok_count, 31, "32 clés au plus (1 + 31)");
        assert_eq!(r.first[34].2.error.as_deref(), Some("created_key_limit"));
    }
    // Q21 : les salons dont la clé a été signée sont enregistrés (réparables), l'étranger non.
    {
        let st = rt.state.lock().await;
        let signed: Vec<_> =
            (0..40).filter(|i| st.created_threads.get(&format!("cm3threadmock{:012}", i + 1)).is_some()).collect();
        assert_eq!(signed.len(), 32, "32 clés signées au plus, toutes enregistrées");
        assert!(st.created_threads.get("cm3threadautre0000000001").is_none());
    }
    // Second worker : délégation retirée pendant qu'il travaille, puis trame interdite.
    env.api.push(json!({ "type": "conversation.wake", "sessionId": SESSION, "authId": AUTH, "reason": "inbox" }));
    let ack = tokio::time::timeout(Duration::from_secs(10), remove_rx.recv()).await.unwrap().unwrap();
    rt.state.lock().await.vault.remove_user(USER);
    ack.send(()).unwrap();
    wait_until("second worker", || report.lock().unwrap().first.len() == 37).await;
    assert_eq!(report.lock().unwrap().first[35].2.error.as_deref(), Some("autonomy_required"));
    assert_eq!(report.lock().unwrap().first[36].2.error.as_deref(), Some("autonomy_required"), "salon non consommé");
    for _ in 0..100 {
        if rt.state.lock().await.convs.get(SESSION).is_some_and(|c| !c.worker.is_active()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(rt.state.lock().await.convs.get(SESSION).is_some_and(|c| !c.worker.is_active()), "worker arrêté");
    assert!(!report.lock().unwrap().survived, "trame de clés interdite : worker tué");
    env.api.with(|st| assert_eq!(st.threads_created, 34, "aucune requête relayée après la trame interdite"));
    synco_ai_runtime::app::shutdown(&rt).await;
}

// ---------------------------------------------------------------------------
// Dashboard (L08) : aucun contenu de conversation dans ses réponses ni dans son stockage
// ---------------------------------------------------------------------------

/// Marqueur injecté partout où un contenu de conversation peut passer par le superviseur.
/// Lance un worker scripté sous le mandat donné : rend l'erreur de `created_key`, le `plan` d'`init` et
/// les alertes du superviseur.
async fn under_mandate(mandate: Mandate, extra_config: &str) -> (Option<String>, wire::PlanInit, Vec<&'static str>) {
    type Seen = (Option<String>, Option<wire::PlanInit>);
    let seen = Arc::new(std::sync::Mutex::new(Seen::default()));
    let s2 = Arc::clone(&seen);
    let script: ScriptFn = Arc::new(move |_, io| {
        let seen = Arc::clone(&s2);
        Box::pin(async move {
            let (mut rd, mut wr) = tokio::io::split(io);
            let init = handshake(&mut rd, &mut wr).await;
            let t = create_thread(&mut rd, &mut wr, "m1").await;
            let c = created_key(&mut rd, &mut wr, &t, [7; 32]).await;
            *seen.lock().unwrap() = (c.error, init.plan);
            let _ = wire::write_json(&mut wr, &WorkerMsg::Done(wire::DoneMsg { reason: wire::DoneReason::Idle })).await;
        })
    });
    let launcher = ScriptedEach { script, n: Default::default() };
    let env = setup_hops_mandate(Arc::new(launcher), 0, None, "http://127.0.0.1:9/v1", 0, mandate, extra_config).await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;
    env.api.push(json!({ "type": "conversation.wake", "sessionId": SESSION, "authId": AUTH, "reason": "inbox" }));
    wait_until("created_key rendu", || seen.lock().unwrap().1.is_some()).await;
    let alerts = env.running.runtime.state.lock().await.alerts.iter().map(|(_, c)| *c).collect();
    let (error, plan) = seen.lock().unwrap().clone();
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
    (error, plan.unwrap(), alerts)
}

/// 12 §10.3 : `created_key` n'est signé que sous un mandat **vérifié** v2 `auto` (et `autonomy.allowed`) ;
/// le worker reçoit le mode vérifié dans `init.plan`, jamais le champ servi.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn created_key_exige_un_mandat_v2_autonome() {
    use synco_e2ee::delegation::MandateMode::{Auto, Plan};
    // v2 auto : signé, mode `auto`.
    let (error, plan, _) = under_mandate(Mandate::V2(Auto, owner_pin()), "").await;
    assert_eq!((error, plan.mode), (None, wire::PlanMode::Auto));
    assert_eq!((plan.concurrency, plan.confirmation_timeout_secs), (4, 604_800), "valeurs par défaut");
    // v2 plan et v1 : refus, mode `plan`.
    for m in [Mandate::V2(Plan, owner_pin()), Mandate::V1] {
        let (error, plan, _) = under_mandate(m, "").await;
        assert_eq!(error.as_deref(), Some("autonomy_required"));
        assert_eq!(plan.mode, wire::PlanMode::Plan);
    }
    // v2 auto mais `autonomy.allowed = false` : traité comme `plan`, signalé au dashboard.
    let (error, plan, alerts) =
        under_mandate(Mandate::V2(Auto, owner_pin()), "[autonomy]\nallowed = false\n[plan]\nconcurrency = 8").await;
    assert_eq!(error.as_deref(), Some("autonomy_required"));
    assert_eq!((plan.mode, plan.concurrency), (wire::PlanMode::Plan, 8));
    assert!(alerts.contains(&"autonomy_disabled_by_config"), "{alerts:?}");
}

/// Plan des demandes `sign_message` de test.
const SIGN_PLAN: &str = "6c2d3e4f-5061-4b72-8c83-a4b5c6d7e8f9";
const SIGN_CMID: &str = "5f1e2d3c-4b5a-4968-8776-655443322110";

/// Une demande `sign_message` : valide par défaut (message.send de `text` dans `THREAD`, révision 0),
/// chaque cas de refus ne change qu'un seul champ.
#[derive(Clone)]
struct SignCase {
    id: &'static str,
    n: u64,
    kind: synco_e2ee::message::DeclarationKind,
    rev: u64,
    /// Salon signé (AAD, octets) ; sa clé chiffre le message.
    thread: String,
    thread_key: [u8; 32],
    /// Cible déclarée (`None` : salon venu par `argsRefs`, ou `messageId` pour une modification).
    target: Value,
    args_refs: Option<Value>,
    text: String,
    /// Texte réellement chiffré (défaut : `text`).
    sealed_text: Option<String>,
    /// `n` du sel (défaut : `n`).
    salt_n: Option<u64>,
    /// Sel de l'enveloppe remplacé.
    envelope_salt: Option<[u8; 32]>,
    /// Clair brut au lieu de l'enveloppe `{ salt, text }`.
    raw_plain: bool,
    /// Chiffré quelconque.
    junk_ciphertext: bool,
    user: &'static str,
    org: &'static str,
    /// Signature de la déclaration : `None` = clé épinglée de `USER` ; `Some(k)` = autre clé ; `fake_sig` = [7; 64].
    other_signer: Option<[u8; 32]>,
    fake_sig: bool,
    delegation: Option<&'static str>,
    td_override: Option<&'static str>,
}

impl SignCase {
    fn ok(id: &'static str, n: u64) -> Self {
        Self {
            id,
            n,
            kind: synco_e2ee::message::DeclarationKind::Send,
            rev: 0,
            thread: THREAD.into(),
            thread_key: THREAD_KEY,
            target: json!({ "threadId": THREAD }),
            args_refs: None,
            text: "Bonjour <@:cm3member00000000000001>".into(),
            sealed_text: None,
            salt_n: None,
            envelope_salt: None,
            raw_plain: false,
            junk_ciphertext: false,
            user: USER,
            org: ORG,
            other_signer: None,
            fake_sig: false,
            delegation: None,
            td_override: None,
        }
    }

    /// Demande construite comme le worker (sel HKDF sous `CK`, enveloppe, AAD `rt1:<délégation>`).
    fn request(&self, deleg: &str, user_key: &EcSigningKey) -> wire::SignMessageReq {
        use synco_e2ee::message::{
            TextDeclaration, declaration_signed_bytes, encode_text_envelope, encrypt_thread_message_v3, format_td,
            text_commit, text_salt, thread_aad_v3,
        };
        let ck = SymmetricKey::from_bytes(CK);
        let salt = text_salt(&ck, SESSION, SIGN_PLAN, self.salt_n.unwrap_or(self.n)).unwrap();
        let d = TextDeclaration {
            org_id: self.org.into(),
            user_id: self.user.into(),
            plan_id: SIGN_PLAN.into(),
            n: self.n,
            kind: self.kind,
            target: self.target.as_object().unwrap().clone(),
            args_refs: self.args_refs.as_ref().map(|r| r.as_object().unwrap().clone()),
            text_commit: text_commit(&salt, &self.text),
        };
        let bytes = declaration_signed_bytes(&d).unwrap();
        let sig = match (self.fake_sig, self.other_signer) {
            (true, _) => [7u8; 64],
            (false, Some(k)) => EcSigningKey::from_scalar(&k).unwrap().sign(bytes.as_bytes()),
            (false, None) => user_key.sign(bytes.as_bytes()),
        };
        let td = self.td_override.map_or_else(|| format_td(&d, &sig).unwrap(), str::to_owned);
        let delegation = self.delegation.unwrap_or(deleg);
        let sealed = self.sealed_text.as_deref().unwrap_or(&self.text);
        let envelope_salt = self.envelope_salt.unwrap_or(*salt);
        let plain = if self.raw_plain {
            sealed.to_owned()
        } else {
            encode_text_envelope(&synco_e2ee::encoding::hex(&envelope_salt), sealed).unwrap()
        };
        let aad = thread_aad_v3(&self.thread, USER, SIGN_CMID, &format!("rt1:{deleg}"), self.rev);
        let ct =
            encrypt_thread_message_v3(&SymmetricKey::from_bytes(self.thread_key), &aad, &plain, &mut OsRandom).unwrap();
        wire::SignMessageReq {
            id: self.id.into(),
            thread_id: self.thread.clone(),
            client_msg_id: SIGN_CMID.into(),
            delegation_id: delegation.into(),
            iv_b64: ct.iv_b64,
            ciphertext_b64: if self.junk_ciphertext { "Y2hpZmZyZS1kZS10ZXN0".into() } else { ct.ciphertext_b64 },
            rev: self.rev,
            td,
        }
    }
}

/// Cas de `sign_message` : un valide, puis des refus qui ne diffèrent du valide que par un champ.
fn sign_cases() -> Vec<SignCase> {
    use synco_e2ee::message::DeclarationKind::Edit;
    let ok = SignCase::ok;
    let edit = |id, n, rev| SignCase {
        kind: Edit,
        rev,
        target: json!({ "messageId": "cm3messageexample00000001" }),
        ..ok(id, n)
    };
    let mentions = |k: usize| (0..k).map(|i| format!(" <@:cm3member{i:014}>")).collect::<String>();
    vec![
        ok("ok", 1),
        // Rejeu de la même action, même révision (nouveau chiffré) : une seule signature.
        ok("rejeu", 1),
        SignCase { delegation: Some("b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e"), ..ok("autre-delegation", 3) },
        SignCase { user: BAD_USER, ..ok("autre-utilisateur", 4) },
        SignCase { org: "cm3orgautre0000000000001", ..ok("autre-org", 5) },
        SignCase {
            thread: "cm3threadinconnu00000001".into(),
            target: json!({ "threadId": "cm3threadinconnu00000001" }),
            ..ok("salon-non-delegue", 6)
        },
        SignCase { td_override: Some("td1:x:y"), ..ok("td-illisible", 7) },
        SignCase { fake_sig: true, ..ok("signature-utilisateur-fausse", 8) },
        SignCase { other_signer: Some([0x42; 32]), ..ok("signee-par-une-autre-cle", 9) },
        SignCase { sealed_text: Some("Autre texte".into()), ..ok("autre-texte", 10) },
        SignCase { envelope_salt: Some([0x5a; 32]), ..ok("sel-de-l-enveloppe-faux", 11) },
        SignCase { junk_ciphertext: true, ..ok("chiffre-quelconque", 12) },
        SignCase { raw_plain: true, ..ok("sans-enveloppe", 13) },
        // Salon délégué, mais autre que la cible déclarée.
        SignCase { thread: burst_thread(0), thread_key: BURST_KEY, ..ok("autre-salon", 14) },
        // Salon venu par `argsRefs` (sortie d'une autre action) : le superviseur ne peut pas le comparer.
        SignCase {
            thread: burst_thread(0),
            thread_key: BURST_KEY,
            target: json!({}),
            args_refs: Some(json!({ "threadId": "$1.id" })),
            ..ok("salon-par-argsrefs", 15)
        },
        SignCase { rev: 1, ..ok("envoi-en-revision-1", 16) },
        edit("modification-en-revision-0", 17, 0),
        edit("modification-en-revision-1", 18, 1),
        SignCase { text: format!("Onze{}", mentions(11)), ..ok("onze-mentions", 19) },
        SignCase { text: format!("Dix{}", mentions(10)), ..ok("dix-mentions", 20) },
        // Sel d'une autre action (texte engagé avec ce sel, de façon cohérente).
        SignCase { salt_n: Some(99), ..ok("sel-d-une-autre-action", 21) },
    ]
}

/// Demandes `sign_message` d'un worker scripté sous le mandat donné ; rend `init.delegationId`, les
/// réponses, les demandes et la `csk` du runtime.
async fn sign_under_mandate(
    mandate: Mandate,
) -> (Option<String>, Vec<wire::MessageSignatureMsg>, Vec<wire::SignMessageReq>, Vec<(&'static str, u16)>, RuntimeCsk) {
    type Seen =
        (Option<Option<String>>, Vec<wire::MessageSignatureMsg>, Vec<wire::SignMessageReq>, Vec<(&'static str, u16)>);
    let seen = Arc::new(std::sync::Mutex::new(Seen::default()));
    // Clé d'identité de `USER`, connue une fois le banc monté (la déclaration est signée par l'app).
    let user_scalar: Arc<std::sync::Mutex<Option<[u8; 32]>>> = Arc::default();
    let (s2, u2) = (Arc::clone(&seen), Arc::clone(&user_scalar));
    let script: ScriptFn = Arc::new(move |_, io| {
        let (seen, user_scalar) = (Arc::clone(&s2), Arc::clone(&u2));
        Box::pin(async move {
            let (mut rd, mut wr) = tokio::io::split(io);
            let init = handshake(&mut rd, &mut wr).await;
            let deleg = init.delegation_id.clone().unwrap_or_else(|| "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d".into());
            let user_key = EcSigningKey::from_scalar(&user_scalar.lock().unwrap().unwrap()).unwrap();
            let reqs: Vec<wire::SignMessageReq> = sign_cases().iter().map(|c| c.request(&deleg, &user_key)).collect();
            let mut out = Vec::new();
            for r in reqs.clone() {
                wire::write_json(&mut wr, &WorkerMsg::SignMessage(r)).await.unwrap();
                loop {
                    if let SupervisorMsg::MessageSignature(m) = read(&mut rd).await {
                        out.push(m);
                        break;
                    }
                }
            }
            // Relecture M5 : écritures relayées d'un message signé, `references` = jetons du texte déclaré.
            let mut relayed = Vec::new();
            if let (Some(ok), Some(ten)) = (out[0].signature.clone(), out[19].signature.clone()) {
                // `iv` `m3` à sept parties (délégation de test `d-good` : pas un UUID, `format_m3_iv` la refuserait).
                let iv = |r: &wire::SignMessageReq, sig: &str| {
                    format!("m3.{}.{}.rt1:{deleg}.{sig}.{}.{}", r.iv_b64, r.client_msg_id, r.rev, r.td)
                };
                let user = |id: &str| json!({ "type": "user", "id": id });
                let member = user("cm3member00000000000001");
                let ten_refs: Vec<Value> = (0..10).map(|i| user(&format!("cm3member{i:014}"))).collect();
                let post = format!("/api/runtime/v1/e2ee/threads/{THREAD}/messages");
                let cases: Vec<(&'static str, HttpMethod, String, Value)> = vec![
                    (
                        "refs-exactes",
                        HttpMethod::Post,
                        post.clone(),
                        json!({ "iv": iv(&reqs[0], &ok), "references": [member] }),
                    ),
                    ("refs-absentes", HttpMethod::Post, post.clone(), json!({ "iv": iv(&reqs[0], &ok) })),
                    (
                        "refs-en-plus",
                        HttpMethod::Post,
                        post.clone(),
                        json!({ "iv": iv(&reqs[0], &ok), "references": [member, user("cm3intrus000000000000001")] }),
                    ),
                    (
                        "refs-d-un-autre-type",
                        HttpMethod::Post,
                        post.clone(),
                        json!({ "iv": iv(&reqs[0], &ok), "references": [{ "type": "role", "id": "cm3member00000000000001" }] }),
                    ),
                    (
                        "variante-du-chemin",
                        HttpMethod::Post,
                        format!("/api/runtime/v1/e2ee/THREADS/{THREAD}/Messages/"),
                        json!({ "iv": iv(&reqs[0], &ok) }),
                    ),
                    (
                        "signature-inconnue",
                        HttpMethod::Post,
                        post.clone(),
                        json!({ "iv": iv(&reqs[0], &synco_e2ee::encoding::b64(&[9u8; 64])), "references": [member] }),
                    ),
                    (
                        "dix-mentions",
                        HttpMethod::Post,
                        post,
                        json!({ "iv": iv(&reqs[19], &ten), "references": ten_refs }),
                    ),
                    (
                        "patch-refs-en-plus",
                        HttpMethod::Patch,
                        "/api/runtime/v1/e2ee/messages/cm3messageexample00000001".into(),
                        json!({ "iv": iv(&reqs[0], &ok), "references": [member, member] }),
                    ),
                ];
                for (name, method, path, body) in cases {
                    for p in SignedRequest::split(name, method, &path, body.to_string().as_bytes(), true) {
                        wire::write_json(&mut wr, &WorkerMsg::SignedRequest(p)).await.unwrap();
                    }
                    let (status, error, _) = response(&mut rd, name).await;
                    relayed.push((name, if error.as_deref() == Some("relay_refused") { 0 } else { status.max(1) }));
                }
            }
            *seen.lock().unwrap() = (Some(init.delegation_id), out, reqs, relayed);
            let _ = wire::write_json(&mut wr, &WorkerMsg::Done(wire::DoneMsg { reason: wire::DoneReason::Idle })).await;
        })
    });
    let launcher = ScriptedEach { script, n: Default::default() };
    let env = setup_hops_mandate(Arc::new(launcher), 0, None, "http://127.0.0.1:9/v1", 0, mandate, "").await;
    *user_scalar.lock().unwrap() = Some(*env.user_key.to_scalar());
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;
    env.api.push(json!({ "type": "conversation.wake", "sessionId": SESSION, "authId": AUTH, "reason": "inbox" }));
    wait_until("signatures rendues", || seen.lock().unwrap().0.is_some()).await;
    let csk = env.running.runtime.keys.public().csk.clone();
    let (deleg, out, reqs, relayed) = seen.lock().unwrap().clone();
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
    (deleg.flatten(), out, reqs, relayed, csk)
}

/// L15-rt (12 §4.3, relecture I1, M5) : la `csk` ne signe un `m3` `rt1:` que sous un mandat v2 `auto`, pour
/// la délégation courante et un salon délégué, et seulement un contenu **lié à l'action** : déclaration
/// signée par la clé épinglée du propriétaire, enveloppe `{ salt, text }` relue sous la clé du salon, sel
/// HKDF(CK) et empreinte de la déclaration, cible, révision, ≤ 10 mentions, une seule signature par
/// `(planId, n, rev)`. Les octets sont reconstruits par le superviseur (propriétaire, `rt1:<délégation>`, `td`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sign_message_lie_le_contenu_signe_a_l_action() {
    use synco_e2ee::delegation::MandateMode::{Auto, Plan};
    let (deleg, out, reqs, relayed, csk) = sign_under_mandate(Mandate::V2(Auto, owner_pin())).await;
    let deleg = deleg.expect("init.delegationId");
    let got: Vec<(&str, Option<&str>)> = out.iter().map(|m| (m.id.as_str(), m.error.as_deref())).collect();
    let refused = Some("sign_refused");
    assert_eq!(
        got,
        [
            ("ok", None),
            ("rejeu", Some("sign_duplicate")),
            ("autre-delegation", Some("delegation_changed")),
            ("autre-utilisateur", refused),
            ("autre-org", refused),
            ("salon-non-delegue", refused),
            ("td-illisible", refused),
            ("signature-utilisateur-fausse", refused),
            ("signee-par-une-autre-cle", refused),
            ("autre-texte", refused),
            ("sel-de-l-enveloppe-faux", refused),
            ("chiffre-quelconque", refused),
            ("sans-enveloppe", refused),
            ("autre-salon", refused),
            ("salon-par-argsrefs", None),
            ("envoi-en-revision-1", refused),
            ("modification-en-revision-0", refused),
            ("modification-en-revision-1", None),
            ("onze-mentions", refused),
            ("dix-mentions", None),
            ("sel-d-une-autre-action", refused),
        ]
    );
    assert!(out.iter().all(|m| m.signature.is_some() == m.error.is_none()));
    let ok = &reqs[0];
    let bytes = synco_e2ee::message::thread_signed_v3(
        &ok.thread_id,
        USER,
        &ok.client_msg_id,
        &format!("rt1:{deleg}"),
        &ok.iv_b64,
        &ok.ciphertext_b64,
        0,
        Some(&ok.td),
    );
    let sig = synco_e2ee::encoding::from_b64(out[0].signature.as_deref().unwrap()).unwrap();
    let domain = synco_e2ee::message::RT_MESSAGE_DOMAIN;
    assert!(csk.verify(bytes.as_bytes(), &sig, domain), "octets reconstruits par le superviseur, td compris");
    // D44 : ML-DSA-87 au domaine des messages, pas à celui des enveloppes rt1.
    assert!(!csk.verify(bytes.as_bytes(), &sig, "synco-e5-rt-entry"));
    // Sans `td` dans les octets, la signature ne vaut rien (la csk couvre la déclaration).
    let without = bytes.rsplit_once('|').unwrap().0;
    assert!(!csk.verify(without.as_bytes(), &sig, domain));
    // Relecture M5 : seules les écritures dont les `references` sont exactement les jetons du texte
    // déclaré partent vers l'API (0 = refusé au relais, sans appel).
    let passed: Vec<(&str, bool)> = relayed.iter().map(|(n, s)| (*n, *s != 0)).collect();
    assert_eq!(
        passed,
        [
            ("refs-exactes", true),
            ("refs-absentes", false),
            ("refs-en-plus", false),
            ("refs-d-un-autre-type", false),
            ("variante-du-chemin", false),
            ("signature-inconnue", false),
            ("dix-mentions", true),
            ("patch-refs-en-plus", false),
        ]
    );
    for m in [Mandate::V2(Plan, owner_pin()), Mandate::V1] {
        let (_, out, _, relayed, _) = sign_under_mandate(m).await;
        assert!(relayed.is_empty());
        assert!(out.iter().all(|m| m.error.as_deref() == Some("autonomy_required") && m.signature.is_none()));
    }
}

const MARKER: &str = "MARQUEUR-CONFIDENTIEL-9f3a7c";

struct Marked;

async fn marked_script(io: tokio::io::DuplexStream) {
    let (mut rd, mut wr) = tokio::io::split(io);
    let SupervisorMsg::Init(init) = read(&mut rd).await else { panic!("init attendu") };
    wire::write_json(&mut wr, &WorkerMsg::Ready(wire::ReadyMsg { pid: 1, version: "test".into() })).await.unwrap();
    while !matches!(read(&mut rd).await, SupervisorMsg::Start(_)) {}
    // Journal avec le marqueur (refusé par le superviseur, jamais copié ailleurs).
    wire::write_json(
        &mut wr,
        &WorkerMsg::Log(wire::LogMsg {
            level: "info".into(),
            code: "marqueur_dans_un_journal".into(),
            fields: [("texte".to_owned(), json!(MARKER)), ("outil".to_owned(), json!(format!("outil_{MARKER}")))]
                .into(),
        }),
    )
    .await
    .unwrap();
    // État et code libres contenant le marqueur : ramenés à `other`.
    wire::write_json(&mut wr, &WorkerMsg::Status(wire::StatusMsg { status: MARKER.into(), reason: None }))
        .await
        .unwrap();
    wire::write_json(
        &mut wr,
        &WorkerMsg::Status(wire::StatusMsg { status: "running".into(), reason: Some(MARKER.into()) }),
    )
    .await
    .unwrap();
    // Évènements chiffrés (ici en clair, pire cas) : texte, appel d'outil avec arguments, résultat.
    for (seq, (t, field)) in
        [("text", "content"), ("tool_call", "args"), ("tool_result", "result")].into_iter().enumerate()
    {
        let event = json!({ "v": 1, "t": t, "epoch": init.lease_epoch, "seq": seq + 1, field: MARKER, "name": MARKER });
        wire::write_json(&mut wr, &WorkerMsg::Event(wire::EventMsg { event })).await.unwrap();
    }
    // Historique de la conversation écrit par le worker (contenu, arguments et résultats d'outils).
    let conv = format!("/api/runtime/v1/conversations/{}", init.session_id);
    let transcript = json!({ "leaseEpoch": init.lease_epoch, "baseRev": 0, "status": "idle", "pendingToolCall": null,
        "consumedInbox": [], "messages": [
            { "id": "m1", "role": "user", "content": MARKER },
            { "id": "m2", "role": "assistant", "content": MARKER,
              "toolCalls": [{ "id": "c1", "name": "search_messages", "args": { "q": MARKER }, "result": MARKER }] },
        ] });
    for p in SignedRequest::split(
        "t1",
        HttpMethod::Put,
        &format!("{conv}/transcript"),
        transcript.to_string().as_bytes(),
        true,
    ) {
        wire::write_json(&mut wr, &WorkerMsg::SignedRequest(p)).await.unwrap();
    }
    // Métriques réelles (sans contenu), puis fin.
    let metrics = wire::Metrics {
        turn: 1,
        steps: 3,
        llm_calls: 3,
        tool_calls: 2,
        tool_errors: 1,
        prompt_tokens: 1234,
        completion_tokens: 321,
        reasoning_tokens: 55,
        cost_eur_micro: 4242,
        turn_duration_ms: 9000,
        ..wire::Metrics::default()
    };
    wire::write_json(&mut wr, &WorkerMsg::Metrics(Box::new(metrics))).await.unwrap();
    wire::write_json(&mut wr, &WorkerMsg::Done(wire::DoneMsg { reason: wire::DoneReason::Idle })).await.unwrap();
    // Laisse le superviseur traiter le relais avant de fermer le pipe.
    tokio::time::sleep(Duration::from_millis(500)).await;
}

impl WorkerLauncher for Marked {
    fn spawn(&self, _spec: WorkerSpec) -> BoxFuture<'_, Result<SpawnedWorker, LaunchError>> {
        Box::pin(async move {
            let (ours, theirs) = tokio::io::duplex(1 << 20);
            let task = tokio::spawn(marked_script(theirs));
            Ok(SpawnedWorker { io: Box::new(ours), process: Box::new(Task(Some(task))) })
        })
    }
    fn name(&self) -> &'static str {
        "marked"
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dashboard_sans_contenu_de_conversation() {
    let env = setup_with(Arc::new(Marked)).await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;
    env.api.push(json!({ "type": "conversation.wake", "sessionId": SESSION, "authId": AUTH, "reason": "inbox" }));
    let addr = env.running.dashboard_addr.expect("dashboard démarré (mot de passe défini)");
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let login = client
        .post(format!("{base}/api/login"))
        .header("origin", &base)
        .header("content-type", "application/json")
        .body(json!({ "password": DASH_PW }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_owned();
    let get = |path: String| {
        let (client, cookie, base) = (client.clone(), cookie.clone(), base.clone());
        async move {
            let r = client.get(format!("{base}{path}")).header("cookie", cookie).send().await.unwrap();
            (r.status().as_u16(), r.text().await.unwrap())
        }
    };
    // Attend la fin de l'exécution (visible dans la liste).
    let mut list = String::new();
    for _ in 0..200 {
        let (_, body) = get("/api/sessions".into()).await;
        let v: Value = serde_json::from_str(&body).unwrap();
        if v["items"].as_array().is_some_and(|i| i.first().is_some_and(|s| s["active"] == false)) {
            list = body;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!list.is_empty(), "exécution terminée attendue");
    let v: Value = serde_json::from_str(&list).unwrap();
    let s = &v["items"][0];
    // Les compteurs sans contenu sont bien là.
    assert_eq!(s["sessionId"], SESSION);
    assert_eq!(s["userId"], USER);
    assert_eq!((s["steps"].as_u64(), s["toolCalls"].as_u64(), s["errors"].as_u64()), (Some(3), Some(2), Some(1)));
    assert_eq!(
        (s["promptTokens"].as_u64(), s["completionTokens"].as_u64(), s["costMicro"].as_u64()),
        (Some(1234), Some(321), Some(4242))
    );
    // Toutes les réponses du dashboard, avec plusieurs filtres et tris.
    let paths = [
        "/api/overview".to_owned(),
        "/api/session".to_owned(),
        "/api/sessions".to_owned(),
        "/api/sessions?sort=cost&desc=false&state=ended&errorsOnly=true".to_owned(),
        format!("/api/sessions?user={USER}&provider=openai&sort=tokens"),
        format!("/api/sessions/{SESSION}"),
        "/api/totals?by=user".to_owned(),
        "/api/totals?by=provider".to_owned(),
        "/".to_owned(),
        "/login".to_owned(),
        "/assets/app.js".to_owned(),
        "/assets/login.js".to_owned(),
        "/assets/style.css".to_owned(),
        "/api/inconnu".to_owned(),
    ];
    let mut total_bytes = 0;
    for p in paths {
        let (status, body) = get(p.clone()).await;
        assert!(status == 200 || status == 404, "{p} : {status}");
        assert!(!body.contains(MARKER), "contenu de conversation dans la réponse de {p}");
        total_bytes += body.len();
    }
    assert!(total_bytes > 1000);
    let (_, detail) = get(format!("/api/sessions/{SESSION}")).await;
    assert!(
        detail.contains("\"k\":\"metrics\"") && detail.contains("\"k\":\"done\""),
        "chronologie sans contenu : {detail}"
    );
    // Stockage : aucun fichier du répertoire d'état ne contient le marqueur ; l'historique existe.
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
    let history: Vec<_> = all_files(&env.state_dir)
        .into_iter()
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("history-")))
        .collect();
    assert_eq!(history.len(), 1, "un fichier d'historique du jour");
    assert!(
        std::fs::read_to_string(&history[0]).unwrap().contains("\"cost_micro\"")
            || std::fs::read_to_string(&history[0]).unwrap().contains("costMicro")
    );
    for path in all_files(&env.state_dir) {
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()), "marqueur dans {}", path.display());
    }
    // L'API simulée, elle, a bien reçu le contenu : le test injecte donc réellement le marqueur.
    env.api.with(|st| {
        assert!(st.conversations[SESSION].messages.iter().any(|m| m.to_string().contains(MARKER)));
    });
}

/// Câblage de `dashboard.trust_proxy_hops` : le dashboard ne reprend PAS `listen.trust_proxy_hops`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dashboard_ignore_listen_trust_proxy_hops() {
    let env = setup_hops(Arc::new(InProcessStubLauncher), 0, None, "http://127.0.0.1:9/v1", 1).await;
    assert_eq!(env.running.runtime.config.listen.trust_proxy_hops, 1);
    assert_eq!(env.running.runtime.config.dashboard.trust_proxy_hops, 0);
    let addr = env.running.dashboard_addr.expect("dashboard démarré");
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let attempt = |i: usize, password: String| {
        let r = client
            .post(format!("{base}/api/login"))
            .header("origin", &base)
            .header("x-forwarded-for", format!("203.0.113.{i}"))
            .header("x-forwarded-proto", "https")
            .header("content-type", "application/json")
            .body(json!({ "password": password }).to_string());
        async move { r.send().await.unwrap() }
    };
    // Un X-Forwarded-Proto forgé sur une connexion directe ne pose pas `Secure`.
    let ok = attempt(0, DASH_PW.into()).await;
    assert_eq!(ok.status(), 200);
    assert!(!ok.headers()["set-cookie"].to_str().unwrap().contains("Secure"));
    let mut codes = Vec::new();
    for i in 0..8 {
        codes.push(attempt(i, "faux".into()).await.status().as_u16());
    }
    assert_eq!(codes, [401, 401, 401, 401, 401, 429, 429, 429], "X-Forwarded-For ignoré : une seule adresse");
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

// ---------------------------------------------------------------------------
// Q25 : épinglage TOFU des clés RSA des membres, appliqué par le vrai superviseur au relais de
// `GET /e2ee/members/keys`
// ---------------------------------------------------------------------------

const OTHER: &str = "cm3membreautre00000000001";

/// JWK RSA synthétique de 2048 bits (l'épinglage ne demande pas une vraie clé).
fn rsa_jwk(seed: u8) -> String {
    let mut n = vec![seed; 256];
    n[0] |= 0x80;
    json!({ "kty": "RSA", "n": synco_e2ee::encoding::b64u(&n), "e": "AQAB" }).to_string()
}

fn spki(seed: u8) -> String {
    synco_ai_runtime::member_pins::MemberKey::from_jwk_str(&rsa_jwk(seed)).unwrap().fingerprint
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cles_rsa_des_membres_epinglees_par_le_superviseur() {
    use synco_ai_runtime::dashboard::routes::OverviewSource as _;
    // Le worker scripté fait un `GET /e2ee/members/keys` à chaque ordre reçu et rend la réponse.
    let (go_tx, go_rx) = tokio::sync::mpsc::channel::<String>(1);
    let (res_tx, res_rx) = tokio::sync::mpsc::channel::<(u16, Value)>(1);
    let go_rx = Arc::new(tokio::sync::Mutex::new(Some(go_rx)));
    let script: ScriptFn = Arc::new(move |_, io| {
        let (go_rx, res_tx) = (Arc::clone(&go_rx), res_tx.clone());
        Box::pin(async move {
            let Some(mut go) = go_rx.lock().await.take() else { return };
            let (mut rd, mut wr) = tokio::io::split(io);
            handshake(&mut rd, &mut wr).await;
            let mut n = 0;
            while let Some(path) = go.recv().await {
                n += 1;
                let id = format!("m{n}");
                for p in SignedRequest::split(&id, HttpMethod::Get, &path, b"", true) {
                    wire::write_json(&mut wr, &WorkerMsg::SignedRequest(p)).await.unwrap();
                }
                let (status, error, body) = response(&mut rd, &id).await;
                let body = serde_json::from_slice(&body).unwrap_or_else(|_| json!({ "relay": error }));
                res_tx.send((status, body)).await.unwrap();
            }
            let _ = wire::write_json(&mut wr, &WorkerMsg::Done(wire::DoneMsg { reason: wire::DoneReason::Idle })).await;
        })
    });
    let env = setup_with(Arc::new(ScriptedEach { script, n: Default::default() })).await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;
    let rt = Arc::clone(&env.running.runtime);
    let members = |user: u8, other: u8| {
        json!([
            { "userId": USER, "publicKey": rsa_jwk(user), "publicSignKey": null },
            { "userId": OTHER, "publicKey": rsa_jwk(other), "publicSignKey": null },
        ])
    };
    let res_rx = Arc::new(tokio::sync::Mutex::new(res_rx));
    let ask_path = |m: Value, path: &str| {
        env.api.with(|st| st.members = m);
        let (go, res, path) = (go_tx.clone(), Arc::clone(&res_rx), path.to_owned());
        async move {
            go.send(path).await.unwrap();
            tokio::time::timeout(Duration::from_secs(10), res.lock().await.recv()).await.unwrap().unwrap()
        }
    };
    let ask = |m: Value| ask_path(m, "/api/runtime/v1/e2ee/members/keys");
    env.api.push(json!({ "type": "conversation.wake", "sessionId": SESSION, "authId": AUTH, "reason": "inbox" }));

    // 1. Première vue : épinglées, réponse transmise telle quelle.
    let (status, body) = ask(members(1, 2)).await;
    assert_eq!(status, 200);
    assert_eq!(body["members"].as_array().unwrap().len(), 2);
    // 2. Même clé : acceptée.
    assert_eq!(ask(members(1, 2)).await.0, 200);
    // Q23 : l'annuaire d'un espace (`?spaceId=`) passe par le même contrôle d'épinglage.
    let space_dir = "/api/runtime/v1/e2ee/members/keys?spaceId=cm3spaceexample0000000001";
    assert_eq!(ask_path(members(1, 2), space_dir).await.0, 200);
    // Revue M1 : variante du chemin (contournerait le contrôle) refusée au relais, sans appel à l'API.
    let directory_calls =
        || env.api.with(|st| st.seen.iter().filter(|r| r.path.to_ascii_lowercase().contains("members")).count());
    let before = directory_calls();
    let (status, body) = ask_path(members(1, 3), "/api/runtime/v1/e2ee/Members/keys/").await;
    assert_eq!((status, body), (0, json!({ "relay": "relay_refused" })));
    assert_eq!(directory_calls(), before, "rien n'est parti vers l'API");
    // 3. Clé substituée (membre sans délégation, donc sans chaîne vérifiable) : refus global.
    let (status, body) = ask(members(1, 3)).await;
    assert_eq!((status, body), (409, json!({ "error": "member_key_changed" })), "aucune clé transmise au worker");
    {
        let st = rt.state.lock().await;
        assert!(st.alerts.iter().any(|(_, c)| *c == "member_rsa_key_changed"), "alerte au dashboard");
        assert_eq!(st.member_pins.get(ORG, OTHER).unwrap().fingerprint, spki(2), "épingle inchangée");
    }
    let o = rt.overview().await;
    assert_eq!(o.member_key_changes.len(), 1);
    assert_eq!(
        (o.member_key_changes[0].user_id.as_str(), o.member_key_changes[0].fingerprint.clone()),
        (OTHER, spki(3))
    );
    assert_eq!(ask(members(1, 3)).await.0, 409, "toujours refusée");
    let (status, body) = ask_path(members(1, 3), space_dir).await;
    assert_eq!((status, body), (409, json!({ "error": "member_key_changed" })), "annuaire d'espace contrôlé aussi");
    env.api
        .with(|st| assert!(st.seen.iter().any(|r| r.path.ends_with("members/keys?spaceId=cm3spaceexample0000000001"))));
    // 4. Rotation légitime de USER : transition signée par sa clé de signature épinglée.
    let k2 = EcSigningKey::generate(&mut OsRandom).unwrap();
    let t = synco_e2ee::identity::sign_identity_transition(
        &env.user_key,
        USER,
        0,
        &rsa_jwk(4),
        &k2.public_key().unwrap().to_canonical(),
    )
    .unwrap();
    env.api.with(|st| {
        st.transitions.insert(
            USER.into(),
            vec![json!({ "seq": t.seq, "oldPublicSignKey": t.old_public_sign_key, "newPublicKey": t.new_public_key,
                "newPublicSignKey": t.new_public_sign_key, "signature": t.signature })],
        );
    });
    assert_eq!(ask(members(4, 2)).await.0, 200, "rotation prouvée acceptée");
    assert_eq!(rt.state.lock().await.member_pins.get(ORG, USER).unwrap().fingerprint, spki(4));
    // 5. Clé substituée pour USER malgré la chaîne (qui aboutit à une autre clé) : refus.
    assert_eq!(ask(members(5, 2)).await.0, 409);
    // 6. Acceptation manuelle par l'admin de la clé affichée (et d'elle seule).
    assert!(!rt.accept_member_key(OTHER.into(), spki(9)).await, "autre empreinte");
    assert!(rt.accept_member_key(OTHER.into(), spki(3)).await);
    assert_eq!(ask(members(4, 3)).await.0, 200, "clé acceptée par l'admin");
    assert_eq!(rt.overview().await.member_key_changes.len(), 1, "reste USER (clé 5)");
    drop(go_tx);
    env.api.with(|st| assert_eq!(st.threads_created, 0));
    synco_ai_runtime::app::shutdown(&rt).await;
    // 7. Persistance : relu depuis le répertoire d'état (comme au redémarrage).
    let reopened = synco_ai_runtime::member_pins::MemberPinStore::open(&env.state_dir).unwrap();
    assert_eq!(reopened.get(ORG, USER).unwrap().fingerprint, spki(4));
    assert_eq!(reopened.get(ORG, OTHER).unwrap().fingerprint, spki(3));
    assert_eq!(reopened.pending(ORG).len(), 1);
}

/// Revue I3 : 2 000 premières vues dans une réponse = une seule écriture, hors du verrou d'état
/// (mesure : durée du contrôle, attente maximale du verrou pendant ce temps) ; au-delà du plafond
/// d'épingles par org, refus fermé.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cles_rsa_charge_et_plafond() {
    use synco_ai_runtime::workers::member_keys_gate;
    /// Plafond abaissé pour le test (le défaut est 50 000, PC28) : réglable par la configuration.
    const MAX_PINS_PER_ORG: usize = 2000;
    let env = setup().await;
    wait_until("appairé", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    let rt = Arc::clone(&env.running.runtime);
    rt.state.lock().await.member_pins.set_max_per_org(MAX_PINS_PER_ORG);
    // Revue M3 : corps illisible → échec fermé.
    for bad in [&b"pas du json"[..], br#"{"members":{}}"#, br#"{"autre":[]}"#] {
        assert_eq!(member_keys_gate(&rt, bad).await, Err("member_keys_unreadable"));
    }
    // Revue M5 : première vue qui ne peut pas être enregistrée → refus fermé et alerte.
    {
        use std::os::unix::fs::PermissionsExt as _;
        let first =
            json!({ "members": [{ "userId": "cm3charge0000000000000000", "publicKey": rsa_jwk(1) }] }).to_string();
        std::fs::set_permissions(&env.state_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = member_keys_gate(&rt, first.as_bytes()).await;
        std::fs::set_permissions(&env.state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result, Err("member_pins_unavailable"));
        assert!(rt.state.lock().await.alerts.iter().any(|(_, c)| *c == "member_pins_not_saved"));
    }
    let members: Vec<Value> = (0..MAX_PINS_PER_ORG)
        .map(|i| json!({ "userId": format!("cm3charge{i:016}"), "publicKey": rsa_jwk(u8::try_from(i % 200).unwrap() + 1) }))
        .collect();
    let body = json!({ "members": members }).to_string();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let probe = {
        let (rt, stop) = (Arc::clone(&rt), Arc::clone(&stop));
        tokio::spawn(async move {
            let mut worst = Duration::ZERO;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let t = std::time::Instant::now();
                drop(rt.state.lock().await);
                worst = worst.max(t.elapsed());
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            worst
        })
    };
    let t = std::time::Instant::now();
    assert_eq!(member_keys_gate(&rt, body.as_bytes()).await, Ok(()));
    let elapsed = t.elapsed();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let worst = probe.await.unwrap();
    eprintln!("mesure I3 : {MAX_PINS_PER_ORG} premières vues en {elapsed:?}, attente maximale du verrou {worst:?}");
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    let text = std::fs::read_to_string(env.state_dir.join(synco_ai_runtime::member_pins::MEMBER_PINS_FILE)).unwrap();
    assert_eq!(text.matches("\"fingerprint\"").count(), MAX_PINS_PER_ORG, "toutes écrites");
    // Même réponse : rien à écrire, acceptée.
    assert_eq!(member_keys_gate(&rt, body.as_bytes()).await, Ok(()));
    // Un membre de plus : plafond, refus fermé, alerte.
    let more = json!({ "members": [{ "userId": "cm3chargeenplus0000000001", "publicKey": rsa_jwk(1) }] }).to_string();
    assert_eq!(member_keys_gate(&rt, more.as_bytes()).await, Err("member_pins_limit"));
    assert!(rt.state.lock().await.alerts.iter().any(|(_, c)| *c == "member_pins_limit"));
    // Revue M5 : échec d'écriture → refus fermé et alerte visible au dashboard.
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&env.state_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let changed =
        json!({ "members": [{ "userId": "cm3charge0000000000000000", "publicKey": rsa_jwk(250) }] }).to_string();
    let result = member_keys_gate(&rt, changed.as_bytes()).await;
    std::fs::set_permissions(&env.state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(result, Err("member_key_changed"), "refus maintenu même si sa mémorisation échoue");
    assert!(rt.state.lock().await.alerts.iter().any(|(_, c)| *c == "member_pins_not_saved"));
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// Revue L05b : vérifications de rotation bornées par réponse, org revérifiée après l'appel
/// `sign-key`, deux réponses concurrentes pour un même membre jamais vu.
/// PC46 : sous un mandat v2 vérifié, `ownerRsaSpkiHex` est l'épingle RSA du propriétaire et prime sur
/// l'épingle TOFU ; une autre clé servie refuse la réponse entière (`member_key_changed`) et alerte ;
/// sous un mandat v1, l'épinglage TOFU actuel s'applique.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn epingle_du_proprietaire_v2_prime_sur_tofu() {
    use synco_ai_runtime::workers::member_keys_gate;
    let body = |m: &[(&str, u8)]| {
        json!({ "members": m.iter().map(|(u, k)| json!({ "userId": u, "publicKey": rsa_jwk(*k) })).collect::<Vec<_>>() })
            .to_string()
    };
    let env = setup().await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    let rt = Arc::clone(&env.running.runtime);
    let org = rt.state.lock().await.org_id.clone().unwrap();
    // Clé conforme à l'épingle du mandat (seed 1) : acceptée, sans épingle TOFU enregistrée.
    assert_eq!(member_keys_gate(&rt, body(&[(USER, 1), (OTHER, 5)]).as_bytes()).await, Ok(()));
    assert!(rt.state.lock().await.member_pins.get(&org, USER).is_none(), "l'épingle du mandat prime sur TOFU");
    assert!(rt.state.lock().await.member_pins.get(&org, OTHER).is_some(), "les autres membres restent en TOFU");
    // Clé servie différente : refus global, alerte, même sans chaîne de rotation.
    assert_eq!(member_keys_gate(&rt, body(&[(USER, 2), (OTHER, 5)]).as_bytes()).await, Err("member_key_changed"));
    assert!(rt.state.lock().await.alerts.iter().any(|(_, c)| *c == "member_rsa_key_changed"));
    synco_ai_runtime::app::shutdown(&rt).await;

    // Mandat v1 : épinglage TOFU (première vue épinglée, aucune épingle de mandat).
    let env = setup_with(Arc::new(InProcessStubLauncher)).await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    let rt = Arc::clone(&env.running.runtime);
    let org = rt.state.lock().await.org_id.clone().unwrap();
    assert_eq!(member_keys_gate(&rt, body(&[(USER, 2)]).as_bytes()).await, Ok(()));
    assert_eq!(rt.state.lock().await.member_pins.get(&org, USER).unwrap().fingerprint, spki(2));
    synco_ai_runtime::app::shutdown(&rt).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cles_rsa_bornes_org_et_concurrence() {
    use synco_ai_runtime::workers::{MAX_ROTATION_LOOKUPS, member_keys_gate};
    let env = setup_with(Arc::new(InProcessStubLauncher)).await;
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    let rt = Arc::clone(&env.running.runtime);
    let org = rt.state.lock().await.org_id.clone().unwrap();
    let body = |m: &[(&str, u8)]| {
        json!({ "members": m.iter().map(|(u, k)| json!({ "userId": u, "publicKey": rsa_jwk(*k) })).collect::<Vec<_>>() })
            .to_string()
    };

    // 1. Au plus MAX_ROTATION_LOOKUPS appels `sign-key` par réponse.
    let users: Vec<String> = (0..MAX_ROTATION_LOOKUPS + 3).map(|i| format!("cm3rotation{i:014}")).collect();
    for u in &users {
        let k = EcSigningKey::generate(&mut OsRandom).unwrap().public_key().unwrap().to_canonical();
        rt.state.lock().await.pins.check_or_pin(u, Some(&k), &[], now()).unwrap();
        env.api.with(|st| st.sign_keys.insert(u.clone(), k.clone()));
    }
    let first: Vec<(&str, u8)> = users.iter().map(|u| (u.as_str(), 1)).collect();
    assert_eq!(member_keys_gate(&rt, body(&first).as_bytes()).await, Ok(()));
    let changed: Vec<(&str, u8)> = users.iter().map(|u| (u.as_str(), 2)).collect();
    let lookups = || env.api.with(|st| st.seen.iter().filter(|r| r.path.contains("cm3rotation")).count());
    let before = lookups();
    assert_eq!(member_keys_gate(&rt, body(&changed).as_bytes()).await, Err("member_key_changed"));
    assert_eq!(lookups() - before, MAX_ROTATION_LOOKUPS, "vérifications de rotation bornées");

    // 2. Rotation valide de USER, mais désappairage pendant l'appel `sign-key` : rien d'installé.
    assert_eq!(member_keys_gate(&rt, body(&[(USER, 1)]).as_bytes()).await, Ok(()));
    let k2 = EcSigningKey::generate(&mut OsRandom).unwrap();
    let t = synco_e2ee::identity::sign_identity_transition(
        &env.user_key,
        USER,
        0,
        &rsa_jwk(4),
        &k2.public_key().unwrap().to_canonical(),
    )
    .unwrap();
    env.api.with(|st| {
        st.slow_sign_key_ms = 400;
        st.transitions.insert(
            USER.into(),
            vec![json!({ "seq": t.seq, "oldPublicSignKey": t.old_public_sign_key, "newPublicKey": t.new_public_key,
                "newPublicSignKey": t.new_public_sign_key, "signature": t.signature })],
        );
    });
    let gate = {
        let (rt, b) = (Arc::clone(&rt), body(&[(USER, 4)]));
        tokio::spawn(async move { member_keys_gate(&rt, b.as_bytes()).await })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    rt.state.lock().await.org_id = None;
    let result = gate.await.unwrap();
    rt.state.lock().await.org_id = Some(org.clone());
    assert_eq!(result, Err("member_pins_unavailable"));
    assert_eq!(
        rt.state.lock().await.member_pins.get(&org, USER).unwrap().fingerprint,
        spki(1),
        "org revérifiée après l'appel réseau : rotation non installée"
    );
    // Même rotation, org stable : acceptée.
    env.api.with(|st| st.slow_sign_key_ms = 0);
    assert_eq!(member_keys_gate(&rt, body(&[(USER, 4)]).as_bytes()).await, Ok(()));
    assert_eq!(rt.state.lock().await.member_pins.get(&org, USER).unwrap().fingerprint, spki(4));

    // 3. Deux réponses concurrentes pour un membre jamais vu, avec deux clés différentes : une seule
    //    est épinglée, l'autre refusée.
    let (a, b) = (body(&[("cm3concurrent0000000000001", 5)]), body(&[("cm3concurrent0000000000001", 6)]));
    let (ra, rb) = tokio::join!(member_keys_gate(&rt, a.as_bytes()), member_keys_gate(&rt, b.as_bytes()));
    let pinned = rt.state.lock().await.member_pins.get(&org, "cm3concurrent0000000000001").unwrap().fingerprint.clone();
    match (ra, rb) {
        (Ok(()), Err("member_key_changed")) => assert_eq!(pinned, spki(5)),
        (Err("member_key_changed"), Ok(())) => assert_eq!(pinned, spki(6)),
        other => panic!("une seule clé doit gagner : {other:?}"),
    }
    synco_ai_runtime::app::shutdown(&rt).await;
}

// ---------------------------------------------------------------------------
// Sous-agents, côté superviseur (L17-sub-rt-1, 15 §2, 06 §3.4, §4.4) : parent et enfants scriptés
// ---------------------------------------------------------------------------

use runtime_protocol::pipe::{ChildEventMsg, ChildProfile, ChildSpawnMsg, KeyKind, WorkerRole};

#[derive(Default, Clone)]
struct ChildSeen {
    init: Option<wire::Init>,
    keys: Vec<(KeyKind, String)>,
    /// Réponses reçues (statut, code relais, corps).
    responses: Vec<(u16, Option<String>, String)>,
    /// L'enfant a obtenu une réponse APRÈS une action interdite (ne doit jamais arriver).
    survived: bool,
    /// Tâche de l'enfant terminée ou interrompue (tué).
    closed: bool,
    /// Rang de son `WorkerSpec` dans `Lab::specs`.
    spec: usize,
}

#[derive(Default)]
struct Lab {
    specs: Vec<WorkerSpec>,
    events: Vec<ChildEventMsg>,
    children: BTreeMap<String, ChildSeen>,
    cmds: Option<tokio::sync::mpsc::UnboundedReceiver<WorkerMsg>>,
    /// Réponses relayées reçues par le parent : `(id, statut)` de la dernière partie.
    parent_responses: Vec<(String, u16)>,
}

type SharedLab = Arc<std::sync::Mutex<Lab>>;

struct LabLauncher(SharedLab);

/// Marque l'enfant `closed` quand sa tâche s'arrête, y compris interrompue (tuée).
struct Closed(SharedLab, String);
impl Drop for Closed {
    fn drop(&mut self) {
        if let Ok(mut l) = self.0.lock() {
            l.children.entry(self.1.clone()).or_default().closed = true;
        }
    }
}

impl WorkerLauncher for LabLauncher {
    fn spawn(&self, spec: WorkerSpec) -> BoxFuture<'_, Result<SpawnedWorker, LaunchError>> {
        Box::pin(async move {
            let index = {
                let mut l = self.0.lock().unwrap();
                l.specs.push(spec);
                l.specs.len() - 1
            };
            let (ours, theirs) = tokio::io::duplex(1 << 20);
            let task = tokio::spawn(lab_worker(Arc::clone(&self.0), theirs, index));
            Ok(SpawnedWorker { io: Box::new(ours), process: Box::new(Task(Some(task))) })
        })
    }
    fn name(&self) -> &'static str {
        "lab"
    }
}

async fn send(wr: &mut Wr, m: &WorkerMsg) {
    let _ = wire::write_json(wr, m).await;
}

async fn lab_worker(lab: SharedLab, io: tokio::io::DuplexStream, index: usize) {
    let (mut rd, mut wr) = tokio::io::split(io);
    let Ok(Frame::Json(j)) = wire::read_frame(&mut rd).await else { return };
    let Ok(SupervisorMsg::Init(init)) = wire::decode_json::<SupervisorMsg>(&j) else { return };
    send(&mut wr, &WorkerMsg::Ready(wire::ReadyMsg { pid: 1, version: "test".into() })).await;
    let mut keys = Vec::new();
    loop {
        match wire::read_frame(&mut rd).await {
            Ok(Frame::Keys(k)) => {
                for e in wire::KeyFrame::decode(&k).unwrap().entries {
                    keys.push((e.kind, e.reference));
                }
            }
            Ok(Frame::Json(j)) => {
                if matches!(wire::decode_json::<SupervisorMsg>(&j), Ok(SupervisorMsg::Start(_))) {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    match init.child.clone() {
        Some(c) if init.role == Some(WorkerRole::Child) => {
            let id = c.child_id.clone();
            {
                let mut l = lab.lock().unwrap();
                let seen = l.children.entry(id.clone()).or_default();
                seen.init = Some((*init).clone());
                seen.keys = keys;
                seen.spec = index;
            }
            let _guard = Closed(Arc::clone(&lab), id.clone());
            child_script(&lab, &id, &init, &c.task, &mut rd, &mut wr).await;
        }
        _ => parent_script(&lab, &mut rd, &mut wr).await,
    }
}

/// Parent : écrit les commandes du test (`child_spawn`, `child_cancel`, `done` pour quitter) et note les
/// `child_event` reçus.
async fn parent_script(lab: &SharedLab, rd: &mut Rd, wr: &mut Wr) {
    let Some(mut cmds) = lab.lock().unwrap().cmds.take() else { return };
    loop {
        tokio::select! {
            frame = wire::read_frame(rd) => match frame {
                Ok(Frame::Json(j)) => {
                    match wire::decode_json::<SupervisorMsg>(&j) {
                        Ok(SupervisorMsg::ChildEvent(e)) => lab.lock().unwrap().events.push(e),
                        Ok(SupervisorMsg::SignedRequestResponse(r)) if r.last => {
                            lab.lock().unwrap().parent_responses.push((r.id, r.status));
                        }
                        _ => {}
                    }
                }
                Ok(Frame::Keys(_)) => {}
                Err(_) => return,
            },
            cmd = cmds.recv() => match cmd {
                Some(WorkerMsg::Done(d)) => {
                    send(wr, &WorkerMsg::Done(d)).await;
                    return;
                }
                Some(m) => send(wr, &m).await,
                None => return,
            },
        }
    }
}

/// Requête relayée ; `None` si aucune réponse (enfant tué).
async fn child_request(
    rd: &mut Rd,
    wr: &mut Wr,
    id: &str,
    method: HttpMethod,
    path: &str,
    body: &[u8],
) -> Option<(u16, Option<String>, String)> {
    for p in SignedRequest::split(id, method, path, body, true) {
        wire::write_json(wr, &WorkerMsg::SignedRequest(p)).await.ok()?;
    }
    let mut buf = Reassembly::default();
    loop {
        let Ok(Frame::Json(j)) = wire::read_frame(rd).await else { return None };
        if let Ok(SupervisorMsg::SignedRequestResponse(r)) = wire::decode_json::<SupervisorMsg>(&j)
            && r.id == id
        {
            buf.push(r.part, &r.body, wire::MAX_RELAY_RESPONSE_BYTES).unwrap();
            if r.last {
                return Some((r.status, r.error, String::from_utf8_lossy(&buf.into_body()).into_owned()));
            }
        }
    }
}

/// Comportement d'un enfant, lu dans sa tâche (`final`, `block`, `manifest`, `exec:<n>:<outil>`, `route:<M>:<chemin>`,
/// `msg:<id>`, `sign`, `keys`, `spawn`, `status`).
async fn child_script(lab: &SharedLab, id: &str, init: &wire::Init, task: &str, rd: &mut Rd, wr: &mut Wr) {
    let conv = format!("/api/runtime/v1/conversations/{}", init.session_id);
    let note = |r: Option<(u16, Option<String>, String)>| {
        if let Some(r) = r {
            lab.lock().unwrap().children.entry(id.to_owned()).or_default().responses.push(r);
        }
    };
    let finish = |text: &str| {
        WorkerMsg::ChildOutput(wire::ChildOutputMsg {
            kind: wire::ChildOutputKind::Final,
            text: text.to_owned(),
            proposals: None,
        })
    };
    let done = WorkerMsg::Done(wire::DoneMsg { reason: wire::DoneReason::Idle });
    let mut parts = task.splitn(3, ':');
    match parts.next().unwrap_or_default() {
        "final" => {}
        "block" => {
            while wire::read_frame(rd).await.is_ok() {}
            return;
        }
        "manifest" => note(child_request(rd, wr, "m1", HttpMethod::Get, &format!("{conv}/tools"), b"").await),
        "msg" => {
            let mid = parts.next().unwrap();
            note(
                child_request(rd, wr, "g1", HttpMethod::Get, &format!("/api/runtime/v1/e2ee/messages/{mid}"), b"")
                    .await,
            );
        }
        "exec" => {
            let n: usize = parts.next().unwrap().parse().unwrap();
            let tool = parts.next().unwrap();
            let body = json!({ "leaseEpoch": init.lease_epoch, "args": {} }).to_string();
            for i in 0..n {
                let path = format!("{conv}/tools/{tool}/execute");
                note(child_request(rd, wr, &format!("call{i}"), HttpMethod::Post, &path, body.as_bytes()).await);
            }
        }
        forbidden => {
            match forbidden {
                "route" => {
                    let method = match parts.next().unwrap() {
                        "PUT" => HttpMethod::Put,
                        "POST" => HttpMethod::Post,
                        "PATCH" => HttpMethod::Patch,
                        _ => HttpMethod::Get,
                    };
                    let path = parts.next().unwrap().replace("{conv}", &conv);
                    let body = json!({ "leaseEpoch": init.lease_epoch, "args": {} }).to_string();
                    if child_request(rd, wr, "x1", method, &path, body.as_bytes()).await.is_some() {
                        lab.lock().unwrap().children.entry(id.to_owned()).or_default().survived = true;
                    }
                    return;
                }
                "sign" => {
                    send(
                        wr,
                        &WorkerMsg::SignMessage(wire::SignMessageReq {
                            id: "s1".into(),
                            thread_id: "cm3threadexample000000001".into(),
                            client_msg_id: "cm3clientmsg0000000000001".into(),
                            delegation_id: "d-good".into(),
                            iv_b64: "AAAA".into(),
                            ciphertext_b64: "AAAA".into(),
                            rev: 0,
                            td: "x".into(),
                        }),
                    )
                    .await;
                }
                "keys" => {
                    let frame = wire::KeyFrame {
                        op: wire::KeyOp::Add,
                        entries: vec![wire::KeyEntry {
                            kind: KeyKind::Thread,
                            reference: "cm3threadmock000000000001".into(),
                            version: 1,
                            key: Zeroizing::new(vec![1; 32]),
                        }],
                    };
                    let _ = wire::write_keys(wr, &frame.encode().unwrap()).await;
                }
                "spawn" => send(wr, &spawn_msg("petit", ChildProfile::Analyst, "final", &[])).await,
                "status" => send(wr, &WorkerMsg::Status(wire::StatusMsg { status: "idle".into(), reason: None })).await,
                _ => {}
            }
            // Tué avant toute réponse : cette requête ne doit jamais aboutir.
            let after = tokio::time::timeout(
                Duration::from_secs(3),
                child_request(rd, wr, "apres", HttpMethod::Get, &format!("{conv}/tools"), b""),
            )
            .await;
            if matches!(after, Ok(Some(_))) {
                lab.lock().unwrap().children.entry(id.to_owned()).or_default().survived = true;
            }
            return;
        }
    }
    send(wr, &finish("résultat de l'enfant")).await;
    send(wr, &done).await;
    while wire::read_frame(rd).await.is_ok() {}
}

fn spawn_msg(id: &str, profile: ChildProfile, task: &str, refs: &[&str]) -> WorkerMsg {
    WorkerMsg::ChildSpawn(ChildSpawnMsg {
        child_id: id.into(),
        parent_tool_call_id: format!("call_{id}"),
        profile,
        title: format!("Sous-tâche {id}"),
        task: task.into(),
        refs: refs.iter().map(|r| (*r).to_owned()).collect(),
        difficulty: None,
        input: None,
        model: None,
    })
}

/// Manifeste servi au parent : lectures, outils mutants `ask` et `auto`, exclusions.
fn lab_manifest() -> Value {
    let t = |name: &str, mutating: bool, extra: Value| {
        let mut v = json!({ "name": name, "description": "d", "category": "server", "mutating": mutating,
            "interactive": false, "parameters": { "type": "object" } });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    json!({ "version": 7, "tools": [
        t("read_thread_messages", false, json!({})),
        t("list_spaces", false, json!({})),
        t("create_task", true, json!({})),
        t("rename_task", true, json!({})),
        t("spawn_subagent", true, json!({})),
        t("ask_question", false, json!({ "interactive": true })),
        t("send_file", true, json!({})),
        t("create_thread", true, json!({ "category": "client" })),
        t("search_messages", false, json!({ "category": "client" })),
    ] })
}

fn lab_policy(tool_policy: Value, providers: Value) -> Value {
    json!({
        "v": 1, "orgId": ORG, "defaultProvider": "openai", "reasoningEffort": "medium", "providers": providers,
        "runtime": { "enabled": true, "maxDelegationDays": 7, "toolPolicy": tool_policy,
            "limits": { "maxStepsPerTurn": 10, "maxTokensPerConversation": 1000, "maxTokensPerTurn": 500,
                "maxTurnDurationSecs": 60, "maxOutputTokensPerCall": 100 } }
    })
}

/// Superviseur avec le lanceur du labo, `subagents` autorisé au bail ; le parent est lancé et reçoit `cmds`.
async fn lab_env(
    policy: Value,
    extra_config: &str,
    tune: impl FnOnce(&mut common::MockState),
) -> (Env, SharedLab, tokio::sync::mpsc::UnboundedSender<WorkerMsg>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let lab: SharedLab = Arc::new(std::sync::Mutex::new(Lab { cmds: Some(rx), ..Lab::default() }));
    let launcher = Arc::new(LabLauncher(Arc::clone(&lab)));
    let env =
        setup_hops_mandate(launcher, 0, Some(policy), "http://127.0.0.1:9/v1", 0, Mandate::V1, extra_config).await;
    env.api.with(|st| {
        st.lease_features = json!({ "webAllowed": false, "subagentsAllowed": true });
        st.tools = Some(lab_manifest());
        tune(st);
    });
    wait_until("délégations traitées", || env.api.with(|st| st.delegation_status.len() == 2)).await;
    authorize(&env).await;
    env.api.push(json!({ "type": "conversation.wake", "sessionId": SESSION, "authId": AUTH, "reason": "inbox" }));
    wait_until("parent lancé", || lab.lock().unwrap().specs.len() == 1).await;
    (env, lab, tx)
}

fn events_of(lab: &SharedLab, child: &str) -> Vec<ChildEventMsg> {
    lab.lock().unwrap().events.iter().filter(|e| e.child_id == child).cloned().collect()
}

fn ended(lab: &SharedLab, child: &str) -> Option<ChildEventMsg> {
    events_of(lab, child).into_iter().find(|e| e.kind == "done" || e.kind == "failed")
}

fn code(e: &ChildEventMsg) -> &str {
    e.fields.get("code").and_then(Value::as_str).unwrap_or_default()
}

async fn wait_ended(lab: &SharedLab, children: &[&str]) {
    wait_until("enfants terminés", || children.iter().all(|c| ended(lab, c).is_some())).await;
}

/// Invariants 15 §8 : un enfant ne reçoit jamais `CK` ni une clé hors `refs` ; `outils(enfant) ⊆ outils(parent) ∩
/// profil` (manifeste filtré, `toolPolicy` restreinte) ; `init` d'enfant sans signature `rt1`, sans web, plafonds
/// serrés ; cgroup enfant ; compteur de tokens de la conversation partagé avec le parent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enfant_isole_cles_outils_et_init() {
    let policy = lab_policy(json!({ "create_task": "ask" }), json!([{ "id": "openai", "modelId": "gpt-test" }]));
    let (env, lab, cmds) = lab_env(policy, "", |_| {}).await;
    let refs = ["thread:cm3threadexample000000001", "space:cm3spacenotheld000000001", &format!("conv:{SESSION}")];
    cmds.send(spawn_msg("c1", ChildProfile::Synco, "manifest", &refs)).unwrap();
    cmds.send(spawn_msg("c2", ChildProfile::Web, "final", &["thread:cm3threadexample000000001"])).unwrap();
    cmds.send(spawn_msg("c3", ChildProfile::Analyst, "final", &["thread:cm3threadexample000000001"])).unwrap();
    wait_ended(&lab, &["c1", "c2", "c3"]).await;
    {
        let l = lab.lock().unwrap();
        for c in ["c1", "c2", "c3"] {
            let e = l.events.iter().find(|e| e.child_id == c && (e.kind == "done" || e.kind == "failed")).unwrap();
            assert_eq!(e.kind, "done", "{c} : {e:?}");
        }
        let c1 = &l.children["c1"];
        let init = c1.init.as_ref().unwrap();
        let child = init.child.as_ref().unwrap();
        assert_eq!(init.role, Some(WorkerRole::Child));
        assert_eq!((init.session_id.as_str(), init.auth_id.as_str()), (SESSION, AUTH), "autorisation du parent");
        assert_eq!(init.delegation_id, None, "jamais de signature rt1 pour un enfant");
        assert!(!init.web.as_ref().unwrap().available);
        assert!(init.limits.max_steps_per_turn <= 15 && init.limits.max_turn_duration_secs <= 600);
        assert_eq!((child.max_steps, child.max_actions, child.max_result_bytes), (15, 10, 16 * 1024));
        assert_eq!(child.tier.as_deref(), Some("main"));
        assert_eq!(child.allowed_models, ["gpt-test"]);
        // Clés : la seule clé de salon des `refs` détenue par la délégation ; jamais `CK` (même demandée en `refs`).
        assert_eq!(c1.keys, vec![(KeyKind::Thread, "cm3threadexample000000001".to_owned())]);
        let tools: Vec<&str> = init.tool_policy.keys().map(String::as_str).collect();
        assert_eq!(tools, ["list_spaces", "read_thread_messages", "search_messages"]);
        let (status, _, body) = c1.responses[0].clone();
        assert_eq!(status, 200);
        let served: Vec<String> = serde_json::from_str::<Value>(&body).unwrap()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(served, ["read_thread_messages", "list_spaces", "search_messages"], "manifeste filtré");
        for c in ["c2", "c3"] {
            let s = &l.children[c];
            assert!(s.keys.is_empty(), "{c} : aucune clé");
            assert!(s.init.as_ref().unwrap().tool_policy.is_empty(), "{c} : aucun outil (pas de web monté ici)");
        }
        // Cgroup enfant (256 Mio, 32 processus) ; compteur de la conversation partagé avec le parent.
        let parent_meter = l.specs[0].llm.as_ref().unwrap().meters[0].clone();
        let child_specs: Vec<&WorkerSpec> = l.specs.iter().filter(|s| s.child).collect();
        assert_eq!(child_specs.len(), 3);
        for s in child_specs {
            assert_eq!((s.resources.memory_max_bytes, s.resources.pids_max), (256 << 20, 32));
            let m = &s.llm.as_ref().unwrap().meters;
            assert_eq!(m.len(), 2);
            assert_eq!(m[0], parent_meter, "budget de la conversation partagé (G5)");
            assert!(s.web.is_none());
        }
        // En-tête neutre du superviseur.
        let done = l.events.iter().find(|e| e.child_id == "c1" && e.kind == "done").unwrap();
        assert_eq!(done.fields["header"]["profile"], "synco");
        assert_eq!(done.fields["header"]["state"], "done");
        assert_eq!(done.fields["result"], "résultat de l'enfant");
    }
    env.api.with(|st| {
        let tools_reads: Vec<_> = st.seen.iter().filter(|s| s.path.ends_with("/tools")).collect();
        assert!(tools_reads.iter().all(|s| s.auth.as_deref() == Some(AUTH)));
    });
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// Invariant 15 §8 : une `signed_request` d'enfant hors liste fermée (historique, plan, outil `ask`, écriture e2ee),
/// un `sign_message`, une trame `0x02`, un `child_spawn` (profondeur 1) ou un `status` : refusés, enfant tué, rien
/// n'atteint l'API. Un enfant en mode plan ne dépose jamais de plan.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enfant_hors_liste_tue_sans_appel() {
    let policy = lab_policy(json!({ "create_task": "ask" }), json!([{ "id": "openai", "modelId": "gpt-test" }]));
    let (env, lab, cmds) = lab_env(policy, "", |_| {}).await;
    let cases = [
        ("k1", "route:PUT:{conv}/transcript", "child_route_forbidden"),
        ("k2", "route:POST:{conv}/plans", "child_route_forbidden"),
        ("k3", "route:POST:{conv}/tools/create_task/execute", "child_route_forbidden"),
        ("k4", "route:POST:/api/runtime/v1/e2ee/threads/cm3threadexample000000001/messages", "child_route_forbidden"),
        ("k5", "sign", "child_forbidden"),
        ("k6", "keys", "child_forbidden"),
        ("k7", "spawn", "child_forbidden"),
        ("k8", "status", "child_forbidden"),
    ];
    for (id, task, _) in cases {
        cmds.send(spawn_msg(id, ChildProfile::Synco, task, &["thread:cm3threadexample000000001"])).unwrap();
    }
    let ids: Vec<&str> = cases.iter().map(|c| c.0).collect();
    wait_ended(&lab, &ids).await;
    {
        let l = lab.lock().unwrap();
        for (id, _, incident) in cases {
            let e = l.events.iter().find(|e| e.child_id == id && e.kind == "failed").unwrap_or_else(|| panic!("{id}"));
            assert_eq!(code(e), "failed", "{id}");
            assert_eq!(e.fields["header"]["incident"], incident, "{id}");
            assert!(!l.children[id].survived, "{id} : tué avant toute réponse");
        }
        assert!(!l.events.iter().any(|e| e.child_id == "petit"), "profondeur 1 : aucun petit-enfant");
        assert_eq!(l.specs.len(), 9, "parent et 8 enfants, aucun autre lancement");
    }
    env.api.with(|st| {
        for s in &st.seen {
            assert!(!s.path.ends_with("/transcript") && !s.path.contains("/plans"), "{} {}", s.method, s.path);
            assert!(!(s.method == "POST" && s.path.contains("/e2ee/threads/")), "{}", s.path);
        }
        assert!(st.executed.is_empty(), "outil ask jamais exécuté");
    });
    let rt = Arc::clone(&env.running.runtime);
    let st = rt.state.lock().await;
    assert!(has_alert(&st, "child_route_forbidden") && has_alert(&st, "child_forbidden"));
    drop(st);
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// Invariant 15 §8 : au plus 10 outils `auto` mutants par enfant ; le 11ᵉ reçoit `child_action_limit` sans appel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enfant_outils_auto_plafonnes() {
    let policy = lab_policy(json!({ "rename_task": "auto" }), json!([{ "id": "openai", "modelId": "gpt-test" }]));
    let (env, lab, cmds) = lab_env(policy, "", |_| {}).await;
    cmds.send(spawn_msg("e1", ChildProfile::Synco, "exec:11:rename_task", &[])).unwrap();
    wait_ended(&lab, &["e1"]).await;
    {
        let l = lab.lock().unwrap();
        let r = &l.children["e1"].responses;
        assert_eq!(r.len(), 11);
        assert!(r[..10].iter().all(|(s, _, _)| *s == 200));
        assert_eq!(r[10].0, 429);
        assert!(r[10].2.contains("child_action_limit"), "{:?}", r[10]);
    }
    let done = ended(&lab, "e1").unwrap();
    assert_eq!(done.kind, "done");
    assert_eq!(done.fields["header"]["autoActions"].as_array().unwrap().len(), 10);
    env.api.with(|st| assert_eq!(st.executed.len(), 10, "10 outils auto au plus"));
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// Invariants 15 §8 : le 4ᵉ enfant simultané attend, le 9ᵉ du tour est refusé (`subagent_limit`) ; `child_cancel`
/// libère une place ; tuer le parent tue ses enfants et vide sa file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plafonds_file_et_fin_du_parent() {
    let policy = lab_policy(json!({}), json!([{ "id": "openai", "modelId": "gpt-test" }]));
    let (env, lab, cmds) = lab_env(policy, "", |_| {}).await;
    let rt = Arc::clone(&env.running.runtime);
    let ids: Vec<String> = (1..=9).map(|i| format!("b{i}")).collect();
    for id in &ids {
        cmds.send(spawn_msg(id, ChildProfile::Analyst, "block", &[])).unwrap();
    }
    let count = |kind: &str| lab.lock().unwrap().events.iter().filter(|e| e.kind == kind).count();
    wait_until("3 lancés, 5 en file, 1 refusé", || {
        count("started") == 3 && count("queued") == 5 && count("failed") == 1
    })
    .await;
    assert_eq!(code(&ended(&lab, "b9").unwrap()), "subagent_limit");
    {
        let reg = synco_ai_runtime::children::lock(&rt);
        assert_eq!((reg.running_total(), reg.queued_total()), (3, 5));
    }
    // Arrêt d'un enfant lancé : une place se libère pour le suivant de la file.
    let first = lab.lock().unwrap().events.iter().find(|e| e.kind == "started").unwrap().child_id.clone();
    cmds.send(WorkerMsg::ChildCancel(wire::ChildCancelMsg { child_id: first.clone() })).unwrap();
    wait_until("annulé puis remplacé", || count("started") == 4).await;
    assert_eq!(code(&ended(&lab, &first).unwrap()), "cancelled");
    wait_until("enfant annulé tué", || lab.lock().unwrap().children[&first].closed).await;
    // Fin du parent : ses enfants sont tués, sa file vidée.
    let running: Vec<String> = {
        let l = lab.lock().unwrap();
        l.events.iter().filter(|e| e.kind == "started" && e.child_id != first).map(|e| e.child_id.clone()).collect()
    };
    assert_eq!(running.len(), 3);
    cmds.send(WorkerMsg::Done(wire::DoneMsg { reason: wire::DoneReason::Idle })).unwrap();
    wait_until("enfants tués avec le parent", || {
        let l = lab.lock().unwrap();
        running.iter().all(|c| l.children.get(c).is_some_and(|s| s.closed))
    })
    .await;
    wait_until("registre vide", || {
        let reg = synco_ai_runtime::children::lock(&rt);
        reg.running_total() == 0 && reg.queued_total() == 0
    })
    .await;
    assert_eq!(
        lab.lock().unwrap().specs.iter().filter(|s| s.child).count(),
        4,
        "les enfants en file ne partent jamais"
    );
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// Invariant 15 §8 (G5) : budget de la conversation (partagé) ou quota de l'enfant épuisé → enfant arrêté.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_epuise_arrete_l_enfant() {
    let policy = lab_policy(json!({}), json!([{ "id": "openai", "modelId": "gpt-test" }]));
    let (env, lab, cmds) = lab_env(policy, "", |_| {}).await;
    cmds.send(spawn_msg("u1", ChildProfile::Analyst, "block", &[])).unwrap();
    cmds.send(spawn_msg("u2", ChildProfile::Analyst, "block", &[])).unwrap();
    let started = |c: &str| lab.lock().unwrap().children.get(c).is_some_and(|s| s.init.is_some());
    wait_until("enfants lancés", || started("u1") && started("u2")).await;
    let meters = |c: &str| {
        let l = lab.lock().unwrap();
        l.specs[l.children[c].spec].llm.as_ref().unwrap().meters.clone()
    };
    // Quota propre de u1 épuisé (100 000 tokens) : u1 arrêté, u2 continue.
    meters("u1")[1].charge(100_000);
    wait_ended(&lab, &["u1"]).await;
    assert_eq!(code(&ended(&lab, "u1").unwrap()), "budget_exceeded");
    assert!(ended(&lab, "u2").is_none());
    // Budget de la conversation (parent + enfants) épuisé : u2 arrêté aussi.
    meters("u2")[0].charge(10_000);
    wait_ended(&lab, &["u2"]).await;
    assert_eq!(code(&ended(&lab, "u2").unwrap()), "budget_exceeded");
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// Invariant 15 §8 (15 §6.6, §6.7) : un enfant ne part sur un autre fournisseur ou modèle qu'avec une autorisation
/// lue dans l'API (`model_grant_required` sinon, sans lancement) ; `once` ne sert qu'une fois ; un modèle hors de la
/// liste de l'admin est refusé (`model_not_allowed`) ; le mandataire de l'enfant est lié au seul modèle autorisé.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accords_de_modele_lus_dans_l_api() {
    let providers = json!([
        { "id": "openai", "modelId": "gpt-test", "lightModelId": "gpt-light" },
        { "id": "mistral", "modelId": "mistral-large" },
    ]);
    let policy = lab_policy(json!({}), providers);
    let extra = "[llm.providers.mistral]\nbase_url = \"https://api.mistral.ai/v1\"\n";
    let (env, lab, cmds) = lab_env(policy, extra, |st| {
        st.model_grants = vec![
            json!({ "id": "g1", "provider": "mistral", "modelId": "mistral-large", "scope": "once" }),
            json!({ "id": "g2", "provider": "openai", "modelId": "gpt-light", "scope": "conversation" }),
        ];
    })
    .await;
    let with_model = |id: &str, provider: &str, model: &str, difficulty: Option<&str>| {
        let WorkerMsg::ChildSpawn(mut m) = spawn_msg(id, ChildProfile::Analyst, "final", &[]) else { panic!() };
        m.model =
            (!provider.is_empty()).then(|| wire::ChildModel { provider: provider.into(), model_id: model.into() });
        m.difficulty = difficulty.map(str::to_owned);
        WorkerMsg::ChildSpawn(m)
    };
    // m1 : modèle de la liste mais différent du choix du routeur (`main`), sans accord.
    env.api.with(|st| st.model_grants.retain(|g| g["id"] != "g2"));
    cmds.send(with_model("m1", "openai", "gpt-light", None)).unwrap();
    wait_ended(&lab, &["m1"]).await;
    assert_eq!(code(&ended(&lab, "m1").unwrap()), "model_grant_required");
    env.api.with(|st| {
        st.model_grants
            .push(json!({ "id": "g2", "provider": "openai", "modelId": "gpt-light", "scope": "conversation" }))
    });
    cmds.send(with_model("m2", "mistral", "mistral-libre", None)).unwrap();
    cmds.send(with_model("m3", "mistral", "mistral-large", None)).unwrap();
    cmds.send(with_model("m4", "mistral", "mistral-large", None)).unwrap();
    cmds.send(with_model("m5", "openai", "gpt-test", None)).unwrap();
    cmds.send(with_model("m6", "", "", Some("low"))).unwrap();
    cmds.send(with_model("m7", "openai", "gpt-light", None)).unwrap();
    wait_ended(&lab, &["m2", "m3", "m4", "m5", "m6", "m7"]).await;
    assert_eq!(code(&ended(&lab, "m2").unwrap()), "model_not_allowed");
    // `once` consommé une seule fois : un seul des deux enfants part chez mistral.
    let (a, b) = (ended(&lab, "m3").unwrap(), ended(&lab, "m4").unwrap());
    let kinds = [a.kind.as_str(), b.kind.as_str()];
    assert!(kinds.contains(&"done") && kinds.contains(&"failed"), "{a:?} {b:?}");
    let refused = if a.kind == "failed" { &a } else { &b };
    assert_eq!(code(refused), "model_grant_required");
    let granted = if a.kind == "done" { "m3" } else { "m4" };
    for c in ["m5", "m6", "m7"] {
        assert_eq!(ended(&lab, c).unwrap().kind, "done", "{c}");
    }
    {
        let l = lab.lock().unwrap();
        assert!(!l.children.contains_key("m1") && !l.children.contains_key("m2"), "aucun lancement sans accord");
        let init = |c: &str| l.children[c].init.clone().unwrap();
        let spec_of = |model: &str, provider: &str| {
            l.specs.iter().filter(|s| s.child).map(|s| s.llm.clone().unwrap()).find(|r| {
                r.provider == provider && r.allowed_models.snapshot().first().map(String::as_str) == Some(model)
            })
        };
        // Enfant autorisé chez mistral : route liée à ce fournisseur et à ce seul modèle.
        let g = init(granted);
        assert_eq!((g.llm.provider, g.llm.model.as_str()), (wire::LlmProvider::Mistral, "mistral-large"));
        assert_eq!(g.llm.base_url, "https://api.mistral.ai/v1");
        let r = spec_of("mistral-large", "mistral").unwrap();
        assert_eq!(&*r.allowed_models.snapshot(), ["mistral-large".to_owned()]);
        assert_eq!(g.child.as_ref().unwrap().tier, None);
        // Choix du routeur demandé explicitement : sans accord, palier `main`.
        assert_eq!(init("m5").llm.model, "gpt-test");
        // `low` : palier `light`, ensemble `{ light } ∪ paliers supérieurs`.
        let m6 = init("m6");
        assert_eq!((m6.llm.model.as_str(), m6.child.as_ref().unwrap().tier.as_deref()), ("gpt-light", Some("light")));
        assert_eq!(m6.child.as_ref().unwrap().allowed_models, ["gpt-light", "gpt-test"]);
        // Accord `conversation` : non consommé.
        assert_eq!(init("m7").llm.model, "gpt-light");
    }
    env.api.with(|st| {
        assert_eq!(st.consumed_grants, ["g1"], "`once` consommé une fois ; `conversation` jamais");
        assert!(
            !st.seen.iter().any(|s| s.method == "POST" && s.path.ends_with("/model-grants")),
            "aucune route du runtime ne crée d'accord"
        );
    });
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// Politique `subagents` refusée au bail (absente = refusée, PC146) : aucun enfant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sous_agents_fermes_sans_politique() {
    let policy = lab_policy(json!({}), json!([{ "id": "openai", "modelId": "gpt-test" }]));
    let (env, lab, cmds) = lab_env(policy, "", |st| st.lease_features = json!({ "webAllowed": true })).await;
    cmds.send(spawn_msg("p1", ChildProfile::Analyst, "final", &[])).unwrap();
    wait_ended(&lab, &["p1"]).await;
    assert_eq!(code(&ended(&lab, "p1").unwrap()), "subagent_limit");
    assert_eq!(lab.lock().unwrap().specs.len(), 1);
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// PC146 : la politique `subagents` est relue à chaque renouvellement du bail. Un renouvellement qui ne rend plus
/// `subagentsAllowed = true` ferme les sous-agents de ce worker, définitivement : un `child_spawn` ultérieur (le
/// manifeste du parent offre encore `spawn_subagent`) est refusé proprement (`subagent_limit`), rien n'est lancé,
/// même après un renouvellement qui le rendrait de nouveau.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sous_agents_retires_au_renouvellement_du_bail() {
    let policy = lab_policy(json!({}), json!([{ "id": "openai", "modelId": "gpt-test" }]));
    let (env, lab, cmds) = lab_env(policy, "", |_| {}).await;
    // Avant : un enfant est bien lancé.
    cmds.send(spawn_msg("r1", ChildProfile::Analyst, "final", &[])).unwrap();
    wait_ended(&lab, &["r1"]).await;
    assert_eq!(ended(&lab, "r1").unwrap().kind, "done");
    let renew = |id: &str| {
        let path = format!("/api/runtime/v1/conversations/{SESSION}/lease");
        let body = json!({ "leaseEpoch": 1 }).to_string();
        let mut parts = SignedRequest::split(id, HttpMethod::Post, &path, body.as_bytes(), true);
        assert_eq!(parts.len(), 1);
        WorkerMsg::SignedRequest(parts.remove(0))
    };
    let renewed = |id: &str| lab.lock().unwrap().parent_responses.iter().any(|(r, s)| r == id && *s == 200);
    env.api.with(|st| st.lease_features = json!({ "webAllowed": false, "subagentsAllowed": false }));
    cmds.send(renew("bail1")).unwrap();
    wait_until("bail renouvelé", || renewed("bail1")).await;
    cmds.send(spawn_msg("r2", ChildProfile::Analyst, "final", &[])).unwrap();
    wait_ended(&lab, &["r2"]).await;
    assert_eq!(code(&ended(&lab, "r2").unwrap()), "subagent_limit");
    // Définitif pour ce worker : un renouvellement qui le rend de nouveau ne rouvre rien.
    env.api.with(|st| st.lease_features = json!({ "webAllowed": false, "subagentsAllowed": true }));
    cmds.send(renew("bail2")).unwrap();
    wait_until("bail renouvelé", || renewed("bail2")).await;
    cmds.send(spawn_msg("r3", ChildProfile::Analyst, "final", &[])).unwrap();
    wait_ended(&lab, &["r3"]).await;
    assert_eq!(code(&ended(&lab, "r3").unwrap()), "subagent_limit");
    {
        let l = lab.lock().unwrap();
        assert!(l.children.contains_key("r1") && !l.children.contains_key("r2") && !l.children.contains_key("r3"));
    }
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// 15 §6.6 : un accord `once` n'est consommé qu'en dernier, juste avant la mise en file. Un contrôle qui échoue
/// après la lecture de l'accord (ici le manifeste, absent) ne le consomme pas.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accord_once_consomme_en_dernier() {
    let providers = json!([{ "id": "openai", "modelId": "gpt-test" }, { "id": "mistral", "modelId": "mistral-large" }]);
    let extra = "[llm.providers.mistral]\nbase_url = \"https://api.mistral.ai/v1\"\n";
    let (env, lab, cmds) = lab_env(lab_policy(json!({}), providers), extra, |st| {
        st.model_grants =
            vec![json!({ "id": "g1", "provider": "mistral", "modelId": "mistral-large", "scope": "once" })];
        st.tools = None;
    })
    .await;
    let WorkerMsg::ChildSpawn(mut m) = spawn_msg("o1", ChildProfile::Synco, "final", &[]) else { panic!() };
    m.model = Some(wire::ChildModel { provider: "mistral".into(), model_id: "mistral-large".into() });
    cmds.send(WorkerMsg::ChildSpawn(m)).unwrap();
    wait_ended(&lab, &["o1"]).await;
    assert_eq!(ended(&lab, "o1").unwrap().kind, "failed");
    assert!(!lab.lock().unwrap().children.contains_key("o1"), "jamais lancé");
    env.api.with(|st| assert!(st.consumed_grants.is_empty(), "accord once intact : {:?}", st.consumed_grants));
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// `child_cancel` pendant la préparation (manifeste lent) : l'enfant finit `cancelled`, n'est jamais lancé, et son
/// accord `once` n'est pas consommé.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn annulation_pendant_la_preparation() {
    let providers = json!([{ "id": "openai", "modelId": "gpt-test" }, { "id": "mistral", "modelId": "mistral-large" }]);
    let extra = "[llm.providers.mistral]\nbase_url = \"https://api.mistral.ai/v1\"\n";
    let (env, lab, cmds) = lab_env(lab_policy(json!({}), providers), extra, |st| {
        st.model_grants =
            vec![json!({ "id": "g1", "provider": "mistral", "modelId": "mistral-large", "scope": "once" })];
    })
    .await;
    let WorkerMsg::ChildSpawn(mut m) = spawn_msg("a1", ChildProfile::Synco, "final", &[]) else { panic!() };
    m.model = Some(wire::ChildModel { provider: "mistral".into(), model_id: "mistral-large".into() });
    cmds.send(WorkerMsg::ChildSpawn(m)).unwrap();
    // Le manifeste répond en 400 ms : l'annulation arrive pendant la préparation.
    cmds.send(WorkerMsg::ChildCancel(wire::ChildCancelMsg { child_id: "a1".into() })).unwrap();
    wait_ended(&lab, &["a1"]).await;
    let e = ended(&lab, "a1").unwrap();
    assert_eq!((e.kind.as_str(), code(&e)), ("failed", "cancelled"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!lab.lock().unwrap().children.contains_key("a1"), "jamais lancé");
    assert_eq!(synco_ai_runtime::children::lock(&env.running.runtime).queued_total(), 0);
    env.api.with(|st| assert!(st.consumed_grants.is_empty(), "accord once intact"));
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}

/// 15 §6.7, PC151 : l'ensemble de modèles d'un enfant n'est pas figé. Un accord `always` retiré par l'utilisateur
/// (plus servi par l'API) ou un modèle retiré par l'admin (`llm-policy`) cesse d'être servi au mandataire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn modeles_de_l_enfant_lies_a_la_politique() {
    let providers = json!([
        { "id": "openai", "modelId": "gpt-test", "lightModelId": "gpt-light" },
        { "id": "mistral", "modelId": "mistral-large" },
    ]);
    let extra = "[llm.providers.mistral]\nbase_url = \"https://api.mistral.ai/v1\"\n";
    let (env, lab, cmds) = lab_env(lab_policy(json!({}), providers), extra, |st| {
        st.model_grants = vec![
            json!({ "id": "g2", "provider": "openai", "modelId": "gpt-light", "scope": "conversation" }),
            json!({ "id": "g3", "provider": "mistral", "modelId": "mistral-large", "scope": "always" }),
        ];
    })
    .await;
    let rt = Arc::clone(&env.running.runtime);
    let with_model = |id: &str, model: Option<(&str, &str)>| {
        let WorkerMsg::ChildSpawn(mut m) = spawn_msg(id, ChildProfile::Analyst, "block", &[]) else { panic!() };
        m.model = model.map(|(p, x)| wire::ChildModel { provider: p.into(), model_id: x.into() });
        WorkerMsg::ChildSpawn(m)
    };
    cmds.send(with_model("r1", None)).unwrap();
    cmds.send(with_model("l1", Some(("openai", "gpt-light")))).unwrap();
    cmds.send(with_model("x1", Some(("mistral", "mistral-large")))).unwrap();
    let started = |c: &str| lab.lock().unwrap().children.get(c).is_some_and(|s| s.init.is_some());
    wait_until("enfants lancés", || ["r1", "l1", "x1"].iter().all(|c| started(c))).await;
    let set = |c: &str| {
        let l = lab.lock().unwrap();
        l.specs[l.children[c].spec].llm.as_ref().unwrap().allowed_models.snapshot().to_vec()
    };
    assert_eq!(
        (set("r1"), set("l1"), set("x1")),
        (vec!["gpt-test".to_owned()], vec!["gpt-light".to_owned()], vec!["mistral-large".to_owned()])
    );
    // L'utilisateur retire son accord `always` : l'API ne le sert plus, l'enfant n'a plus de modèle.
    env.api.with(|st| st.model_grants.retain(|g| g["id"] != "g3"));
    synco_ai_runtime::children::sync_models(&rt).await;
    assert!(set("x1").is_empty(), "accord always retiré : plus servi");
    assert_eq!((set("r1"), set("l1")), (vec!["gpt-test".to_owned()], vec!["gpt-light".to_owned()]));
    // L'admin retire `gpt-light` de sa liste : l'enfant autorisé sur ce modèle n'est plus servi.
    let fewer = lab_policy(
        json!({}),
        json!([{ "id": "openai", "modelId": "gpt-test" }, { "id": "mistral", "modelId": "mistral-large" }]),
    );
    rt.state.lock().await.policy = Some(serde_json::from_value(fewer).unwrap());
    synco_ai_runtime::children::sync_models(&rt).await;
    assert!(set("l1").is_empty(), "modèle retiré par l'admin");
    assert_eq!(set("r1"), ["gpt-test"]);
    assert!(set("x1").is_empty(), "accord retiré : la politique ne le rétablit pas");
    synco_ai_runtime::app::shutdown(&rt).await;
}

/// L'attente en file est bornée (durée d'un tour du parent) : sans place, l'enfant échoue proprement
/// (`child_queue_timeout`) et n'est jamais lancé.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attente_en_file_bornee() {
    let mut policy = lab_policy(json!({}), json!([{ "id": "openai", "modelId": "gpt-test" }]));
    policy["runtime"]["limits"]["maxTurnDurationSecs"] = json!(2);
    let (env, lab, cmds) = lab_env(policy, "", |_| {}).await;
    let ids = ["w1", "w2", "w3", "w4"];
    for id in ids {
        cmds.send(spawn_msg(id, ChildProfile::Analyst, "block", &[])).unwrap();
    }
    // Les préparations sont concurrentes : l'enfant mis en file n'est pas forcément le dernier demandé.
    wait_until("un enfant expiré en file", || ids.iter().any(|c| ended(&lab, c).is_some())).await;
    let late = *ids.iter().find(|c| ended(&lab, c).is_some()).unwrap();
    let e = ended(&lab, late).unwrap();
    assert_eq!((e.kind.as_str(), code(&e)), ("failed", "failed"));
    assert_eq!(e.fields["header"]["error"], "child_queue_timeout");
    assert!(events_of(&lab, late).iter().any(|e| e.kind == "queued"));
    assert!(!lab.lock().unwrap().children.contains_key(late), "jamais lancé");
    assert_eq!(synco_ai_runtime::children::lock(&env.running.runtime).queued_total(), 0);
    synco_ai_runtime::app::shutdown(&env.running.runtime).await;
}
