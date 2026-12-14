//! Attaques contre le mandataire LLM lui-même (I1, I2, I3), sans bac à sable : un client hostile
//! parle directement au socket d'un worker. Tournent partout (flatpak compris).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs,
    reason = "tests"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use synco_ai_runtime::launcher::{LlmBudget, LlmRoute};
use synco_ai_runtime::sandbox::proxy::{LlmProxy, MAX_CONNECTIONS_PER_WORKER, MAX_REQUEST_BYTES};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

/// Fournisseur simulé : compte les appels reçus.
async fn provider(usage: Option<u64>) -> (String, Arc<Mutex<u32>>) {
    let calls = Arc::new(Mutex::new(0u32));
    let c2 = Arc::clone(&calls);
    let app = axum::Router::new().fallback(move || {
        let calls = Arc::clone(&c2);
        async move {
            *calls.lock().unwrap() += 1;
            let body = match usage {
                Some(t) => format!("{{\"usage\":{{\"total_tokens\":{t}}}}}"),
                None => "{}".to_owned(),
            };
            ([("content-type", "application/json")], body)
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/v1"), calls)
}

/// Modèle autorisé des routes de test (15 §6.7).
const MODEL: &str = "m-main";
/// Corps de chat minimal avec le modèle autorisé.
const CHAT: &str = r#"{"model":"m-main"}"#;

struct Served {
    _dir: tempfile::TempDir,
    socket: std::path::PathBuf,
    _task: tokio::task::JoinHandle<()>,
}

fn serve(proxy: &Arc<LlmProxy>, base: &str, budget: LlmBudget) -> Served {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("llm.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let route = LlmRoute {
        provider: "openai".into(),
        base_url: base.into(),
        budget,
        allowed_models: vec![MODEL.to_owned()].into(),
        meters: Vec::new(),
    };
    let task = proxy.serve(listener, route).unwrap();
    Served { _dir: dir, socket, _task: task }
}

/// Ligne de statut (vide si rien en 10 s : un mandataire sans borne ne doit pas bloquer le test).
async fn status_line(s: &mut UnixStream) -> String {
    let mut buf = Vec::new();
    let read = async {
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n") {
            if s.read(&mut b).await.unwrap_or(0) == 0 {
                break;
            }
            buf.push(b[0]);
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), read).await;
    String::from_utf8_lossy(&buf).trim().to_owned()
}

async fn response(s: &mut UnixStream) -> String {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

async fn simple(socket: &std::path::Path, method: &str, path: &str, body: &str) -> String {
    let mut s = UnixStream::connect(socket).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    response(&mut s).await
}

/// Commence une requête au corps « chunked » sans la finir.
async fn start_chunked(socket: &std::path::Path) -> UnixStream {
    let mut s = UnixStream::connect(socket).await.unwrap();
    s.write_all(b"POST /chat/completions HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
    s
}

async fn send_chunk(s: &mut UnixStream, n: usize) -> std::io::Result<()> {
    s.write_all(format!("{n:x}\r\n").as_bytes()).await?;
    s.write_all(&vec![b'a'; n]).await?;
    s.write_all(b"\r\n").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corps_trop_grand_refuse_sans_appel() {
    let (base, calls) = provider(None).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let srv = serve(&proxy, &base, LlmBudget::default());
    // Taille annoncée au-delà du plafond : refus immédiat.
    let mut s = UnixStream::connect(&srv.socket).await.unwrap();
    let req = format!("POST /chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", 31 * 1024 * 1024);
    s.write_all(req.as_bytes()).await.unwrap();
    assert!(status_line(&mut s).await.contains("413"));
    // Corps « chunked » qui dépasse en cours de route.
    let mut s = start_chunked(&srv.socket).await;
    let mut sent = 0;
    while sent <= MAX_REQUEST_BYTES {
        if send_chunk(&mut s, 1024 * 1024).await.is_err() {
            break;
        }
        sent += 1024 * 1024;
    }
    let _ = s.write_all(b"0\r\n\r\n").await;
    assert!(status_line(&mut s).await.contains("413"));
    assert_eq!(*calls.lock().unwrap(), 0);
}

/// Au plus 4 connexions servies par socket : une cinquième attend que l'une se ferme.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connexions_bornees() {
    let (base, _calls) = provider(Some(10)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let srv = serve(&proxy, &base, LlmBudget::default());
    let mut holders = Vec::new();
    for _ in 0..MAX_CONNECTIONS_PER_WORKER {
        let mut s = start_chunked(&srv.socket).await;
        send_chunk(&mut s, 1024).await.unwrap();
        holders.push(s);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut fifth = UnixStream::connect(&srv.socket).await.unwrap();
    fifth.write_all(b"GET /models HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut b = [0u8; 1];
    assert!(tokio::time::timeout(Duration::from_millis(500), fifth.read(&mut b)).await.is_err(), "5e connexion servie");
    drop(holders);
    let rest = response(&mut fifth).await;
    assert!(rest.starts_with("HTTP/1.1 200"), "{rest}");
}

/// Octets en tampon d'un worker plafonnés : 4 corps de 7 Mio (chacun sous le plafond de 8 Mio) ne
/// tiennent pas dans 16 Mio ; les refusés le sont en `429 proxy_busy`, pas par saturation mémoire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampons_bornes() {
    let (base, _calls) = provider(Some(10)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let srv = serve(&proxy, &base, LlmBudget::default());
    let mut tasks = Vec::new();
    for _ in 0..MAX_CONNECTIONS_PER_WORKER {
        let socket = srv.socket.clone();
        tasks.push(tokio::spawn(async move {
            let mut s = start_chunked(&socket).await;
            // Un corps refusé en cours de route fait fermer la connexion : écriture tolérée.
            for _ in 0..7 {
                if send_chunk(&mut s, 1024 * 1024).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
            status_line(&mut s).await
        }));
    }
    let mut lines = Vec::new();
    for t in tasks {
        lines.push(t.await.unwrap());
    }
    assert!(lines.iter().any(|l| l.contains("429")), "{lines:?}");
}

/// I2 : chemins hors liste refusés sans appel au fournisseur.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chemins_hors_liste() {
    let (base, calls) = provider(None).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let srv = serve(&proxy, &base, LlmBudget::default());
    for (m, p) in [
        ("GET", "/files"),
        ("GET", "/files/file-1/content"),
        ("GET", "/chat/completions?limit=100"),
        ("GET", "/organization/users"),
        ("GET", "/./files"),
        ("DELETE", "/models"),
    ] {
        let r = simple(&srv.socket, m, p, "").await;
        assert!(r.starts_with("HTTP/1.1 404") || r.starts_with("HTTP/1.1 405"), "{m} {p} : {r}");
    }
    assert_eq!(*calls.lock().unwrap(), 0);
}

fn budget(steps: u64, turn_tokens: u64, max_output: u64) -> LlmBudget {
    LlmBudget {
        max_steps_per_turn: steps,
        max_tokens_per_turn: turn_tokens,
        max_tokens_per_conversation: 1_000_000,
        max_turn_duration_secs: 600,
        max_output_tokens_per_call: max_output,
    }
}

fn status(r: &str) -> &str {
    r.get(9..12).unwrap_or("")
}

/// I3 : appels par tour (`maxStepsPerTurn`) comptés par le mandataire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quota_d_appels() {
    let (base, calls) = provider(Some(1)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let srv = serve(&proxy, &base, budget(2, 1_000_000, 0));
    for _ in 0..2 {
        assert_eq!(status(&simple(&srv.socket, "POST", "/chat/completions", CHAT).await), "200");
    }
    let r = simple(&srv.socket, "POST", "/chat/completions", CHAT).await;
    assert!(r.contains("429") && r.contains("proxy_call_budget"), "{r}");
    assert_eq!(*calls.lock().unwrap(), 2);
}

/// I3 : tokens par tour d'après `usage` renvoyé par le fournisseur (+ sortie maximale estimée).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quota_de_tokens_d_apres_usage() {
    let (base, calls) = provider(Some(900)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let srv = serve(&proxy, &base, budget(25, 1_000, 200));
    assert_eq!(status(&simple(&srv.socket, "POST", "/chat/completions", CHAT).await), "200");
    let r = simple(&srv.socket, "POST", "/chat/completions", CHAT).await;
    assert!(r.contains("429") && r.contains("proxy_token_budget"), "{r}");
    assert_eq!(*calls.lock().unwrap(), 1);
}

/// I3 : sans `usage`, estimation bornée (octets / 4) de la requête et de la réponse.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quota_de_tokens_estime() {
    let (base, calls) = provider(None).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let srv = serve(&proxy, &base, budget(25, 1_500, 0));
    let body = format!("{{\"model\":\"m-main\",\"x\":\"{}\"}}", "a".repeat(4_000));
    assert_eq!(status(&simple(&srv.socket, "POST", "/chat/completions", &body).await), "200");
    let r = simple(&srv.socket, "POST", "/chat/completions", &body).await;
    assert!(r.contains("proxy_token_budget"), "{r}");
    assert_eq!(*calls.lock().unwrap(), 1);
}

/// I3 : quota du runtime partagé entre workers, et débit d'appels par worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quota_du_runtime_et_debit() {
    let (base, calls) = provider(Some(800)).await;
    let quota =
        synco_ai_runtime::sandbox::proxy::RuntimeQuota { calls_per_sec: 100, calls_burst: 100, tokens_per_hour: 1_000 };
    let proxy = LlmProxy::new(BTreeMap::new(), quota).unwrap();
    let a = serve(&proxy, &base, budget(25, 1_000_000, 0));
    let b = serve(&proxy, &base, budget(25, 1_000_000, 0));
    assert_eq!(status(&simple(&a.socket, "POST", "/chat/completions", CHAT).await), "200");
    assert_eq!(status(&simple(&a.socket, "POST", "/chat/completions", CHAT).await), "200");
    let r = simple(&b.socket, "POST", "/chat/completions", CHAT).await;
    assert!(r.contains("proxy_runtime_token_budget"), "{r}");
    assert_eq!(*calls.lock().unwrap(), 2);
    // Débit par worker : rafale de 5, puis refus.
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let (base, _) = provider(Some(0)).await;
    let c = serve(&proxy, &base, budget(100, 1_000_000, 0));
    let mut codes = Vec::new();
    for _ in 0..7 {
        codes.push(simple(&c.socket, "GET", "/models", "").await);
    }
    assert!(codes.iter().any(|r| r.contains("proxy_rate_limited")), "{codes:?}");
}

/// 15 §6.7 : un modèle hors de l'ensemble autorisé est refusé en `403 proxy_model_forbidden`, SANS appel au
/// fournisseur ni prise sur les quotas ; échoue sans le contrôle de modèle du mandataire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn modele_hors_liste_refuse_sans_appel() {
    let (base, calls) = provider(Some(1)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let srv = serve(&proxy, &base, budget(1, 1_000_000, 0));
    for body in [
        r#"{"model":"gpt-plus-cher"}"#,
        r#"{"model":"m-main","model":"gpt-plus-cher"}"#,
        r#"{"model":"m-main","Model":"gpt-plus-cher"}"#,
    ] {
        let r = simple(&srv.socket, "POST", "/chat/completions", body).await;
        assert_eq!(status(&r), "403", "{body} : {r}");
        assert!(r.contains("proxy_model_forbidden"), "{r}");
    }
    for body in ["{}", "pas du json", r#"{"model":7}"#, ""] {
        let r = simple(&srv.socket, "POST", "/chat/completions", body).await;
        assert_eq!(status(&r), "400", "{body} : {r}");
        assert!(r.contains("proxy_model_missing"), "{r}");
    }
    assert_eq!(*calls.lock().unwrap(), 0, "le fournisseur ne doit jamais être appelé");
    // Les refus de modèle n'ont pas consommé l'unique appel du tour : le modèle autorisé passe encore.
    assert_eq!(status(&simple(&srv.socket, "POST", "/chat/completions", CHAT).await), "200");
    assert_eq!(*calls.lock().unwrap(), 1);
}

/// Un enfant sur un autre fournisseur n'a que son modèle autorisé ; `GET /models` reste permis (sans effet).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ensemble_autorise_du_worker_et_liste_des_modeles() {
    let (base, calls) = provider(Some(1)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("llm.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let route = LlmRoute {
        provider: "openai".into(),
        base_url: base.clone(),
        budget: LlmBudget::default(),
        allowed_models: vec!["seul-autorise".to_owned()].into(),
        meters: Vec::new(),
    };
    let _task = proxy.serve(listener, route).unwrap();
    // Le modèle principal du parent n'est pas dans l'ensemble de cet enfant.
    let r = simple(&socket, "POST", "/chat/completions", CHAT).await;
    assert!(r.contains("proxy_model_forbidden"), "{r}");
    assert_eq!(status(&simple(&socket, "POST", "/chat/completions", r#"{"model":"seul-autorise"}"#).await), "200");
    assert_eq!(status(&simple(&socket, "GET", "/models", "").await), "200");
    assert_eq!(*calls.lock().unwrap(), 2);
}

/// Ensemble vide : tout est refusé (jamais « tout est permis »).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ensemble_vide_refuse_tout() {
    let (base, calls) = provider(Some(1)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("llm.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let route = LlmRoute {
        provider: "openai".into(),
        base_url: base,
        budget: LlmBudget::default(),
        allowed_models: Vec::new().into(),
        meters: Vec::new(),
    };
    let _task = proxy.serve(listener, route).unwrap();
    assert!(simple(&socket, "POST", "/chat/completions", CHAT).await.contains("proxy_model_forbidden"));
    assert_eq!(*calls.lock().unwrap(), 0);
}

/// 15 §6.7 : l'ensemble autorisé est partagé avec le superviseur ; un modèle retiré par l'admin est refusé aussitôt, sans
/// relancer le worker. Échoue si la route garde l'ensemble figé au lancement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ensemble_autorise_mis_a_jour_en_cours_de_route() {
    let (base, calls) = provider(Some(1)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("llm.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let models: synco_ai_runtime::launcher::ModelSet = vec!["m-main".to_owned(), "m-strong".to_owned()].into();
    let route = LlmRoute {
        provider: "openai".into(),
        base_url: base,
        budget: LlmBudget::default(),
        allowed_models: models.clone(),
        meters: Vec::new(),
    };
    let _task = proxy.serve(listener, route).unwrap();
    let strong = r#"{"model":"m-strong"}"#;
    assert_eq!(status(&simple(&socket, "POST", "/chat/completions", strong).await), "200");
    models.set(vec!["m-main".to_owned()]);
    assert!(simple(&socket, "POST", "/chat/completions", strong).await.contains("proxy_model_forbidden"));
    assert_eq!(status(&simple(&socket, "POST", "/chat/completions", CHAT).await), "200");
    assert_eq!(*calls.lock().unwrap(), 2);
}

// ---------------------------------------------------------------------------------------------
// Fournisseur `anthropic` (L17-anthropic, PC153) : injection de `x-api-key`, modèle, métrage.
// ---------------------------------------------------------------------------------------------

const ANTHROPIC_KEY: &str = "sk-ant-CLE-SECRETE-DU-RUNTIME";

type Seen = Arc<Mutex<Vec<Vec<(String, String)>>>>;

/// Fournisseur simulé qui garde les en-têtes reçus et répond avec un `usage` au format Anthropic.
async fn anthropic_provider() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let s2 = Arc::clone(&seen);
    let app = axum::Router::new().fallback(move |headers: axum::http::HeaderMap| {
        let seen = Arc::clone(&s2);
        async move {
            let h =
                headers.iter().map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("?").to_owned())).collect();
            seen.lock().unwrap().push(h);
            ([("content-type", "application/json")], r#"{"usage":{"input_tokens":600,"output_tokens":300}}"#)
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/v1"), seen)
}

fn serve_anthropic(base: &str, key: Option<&str>, budget: LlmBudget) -> (Served, Arc<LlmProxy>) {
    let mut secrets = BTreeMap::new();
    if let Some(k) = key {
        secrets.insert(
            "anthropic".to_owned(),
            synco_ai_runtime::config::ProviderSecret(zeroize::Zeroizing::new(k.as_bytes().to_vec())),
        );
    }
    let proxy = LlmProxy::new(secrets, Default::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("llm.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let route = LlmRoute {
        provider: "anthropic".into(),
        base_url: base.into(),
        budget,
        allowed_models: vec![MODEL.to_owned()].into(),
        meters: Vec::new(),
    };
    let task = proxy.serve(listener, route).unwrap();
    (Served { _dir: dir, socket, _task: task }, proxy)
}

async fn with_headers(socket: &std::path::Path, method: &str, path: &str, extra: &str, body: &str) -> String {
    let mut s = UnixStream::connect(socket).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    response(&mut s).await
}

/// PC153 : le mandataire pose `x-api-key` et `anthropic-version` ; ce que le worker envoie (clé, version, bêta,
/// `authorization`) n'atteint jamais le fournisseur. Échoue sans l'injection ou sans la liste d'en-têtes relayés.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anthropic_cle_injectee_par_le_mandataire() {
    let (base, seen) = anthropic_provider().await;
    let (srv, _p) = serve_anthropic(&base, Some(ANTHROPIC_KEY), budget(25, 1_000_000, 0));
    let hostile = "x-api-key: sk-ant-du-worker\r\nanthropic-version: 1999-01-01\r\nanthropic-beta: tout\r\nAuthorization: Bearer pirate\r\n";
    let r = with_headers(&srv.socket, "POST", "/messages", hostile, CHAT).await;
    assert_eq!(status(&r), "200", "{r}");
    assert!(!r.contains(ANTHROPIC_KEY), "la clé ne revient jamais au worker : {r}");
    let seen = seen.lock().unwrap();
    let h = &seen[0];
    let get = |n: &str| h.iter().filter(|(k, _)| k == n).map(|(_, v)| v.as_str()).collect::<Vec<_>>();
    assert_eq!(get("x-api-key"), vec![ANTHROPIC_KEY]);
    assert_eq!(get("anthropic-version"), vec!["2023-06-01"]);
    assert!(get("anthropic-beta").is_empty() && get("authorization").is_empty(), "{h:?}");
}

/// Sans clé configurée : refus `provider_not_configured`, aucun appel au fournisseur.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anthropic_sans_cle_refuse() {
    let (base, seen) = anthropic_provider().await;
    let (srv, _p) = serve_anthropic(&base, None, budget(25, 1_000_000, 0));
    let r = with_headers(&srv.socket, "POST", "/messages", "x-api-key: du-worker\r\n", CHAT).await;
    assert!(r.contains("provider_not_configured"), "{r}");
    assert!(seen.lock().unwrap().is_empty());
}

/// Chemins : `/messages` et `GET /models` seulement ; `/chat/completions` (autre dialecte) refusé.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anthropic_chemins_et_modele() {
    let (base, seen) = anthropic_provider().await;
    let (srv, _p) = serve_anthropic(&base, Some(ANTHROPIC_KEY), budget(25, 1_000_000, 0));
    for (m, p) in
        [("POST", "/chat/completions"), ("POST", "/messages?beta=true"), ("GET", "/messages"), ("POST", "/v1/messages")]
    {
        assert_eq!(status(&simple(&srv.socket, m, p, CHAT).await), "404", "{m} {p}");
    }
    // Modèle hors liste refusé AUSSI pour Anthropic, sans appel.
    let r = simple(&srv.socket, "POST", "/messages", r#"{"model":"claude-opus-5-5"}"#).await;
    assert!(status(&r) == "403" && r.contains("proxy_model_forbidden"), "{r}");
    let r = simple(&srv.socket, "POST", "/messages", r#"{"messages":[]}"#).await;
    assert!(status(&r) == "400" && r.contains("proxy_model_missing"), "{r}");
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(status(&simple(&srv.socket, "GET", "/models", "").await), "200");
    assert_eq!(status(&simple(&srv.socket, "POST", "/messages", CHAT).await), "200");
}

/// Métrage : `usage` Anthropic (entrée 600 + sortie 300) compte pour 900 tokens du tour.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anthropic_tokens_comptes_d_apres_usage() {
    let (base, seen) = anthropic_provider().await;
    let (srv, _p) = serve_anthropic(&base, Some(ANTHROPIC_KEY), budget(25, 1_000, 200));
    assert_eq!(status(&simple(&srv.socket, "POST", "/messages", CHAT).await), "200");
    let r = simple(&srv.socket, "POST", "/messages", CHAT).await;
    assert!(r.contains("429") && r.contains("proxy_token_budget"), "{r}");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// La clé Anthropic ne part que vers `api.anthropic.com` : toute autre route est refusée à la mise en service.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anthropic_hote_impose() {
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    for base in
        ["https://api.example.com/v1", "https://api.anthropic.com.evil.example/v1", "https://api.anthropic.com:8443/v1"]
    {
        let dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::UnixListener::bind(dir.path().join("s")).unwrap();
        let route = LlmRoute {
            provider: "anthropic".into(),
            base_url: base.into(),
            budget: LlmBudget::default(),
            allowed_models: vec![MODEL.to_owned()].into(),
            meters: Vec::new(),
        };
        assert!(proxy.serve(listener, route).is_err(), "{base}");
    }
}

/// Revue sécurité I1 : aucun outil serveur du fournisseur ni champ à effet externe ne traverse le mandataire,
/// pour Anthropic comme pour les API compatibles OpenAI ; `max_tokens` plafonné. Échoue sans `check_body`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outils_serveur_et_champs_externes_refuses() {
    let (base, seen) = anthropic_provider().await;
    let (srv, _p) = serve_anthropic(&base, Some(ANTHROPIC_KEY), budget(25, 1_000_000, 4096));
    for body in [
        r#"{"model":"m-main","tools":[{"type":"web_fetch_20260209","name":"web_fetch"}]}"#,
        r#"{"model":"m-main","tools":[{"name":"a","input_schema":{}},{"type":"web_search_20260209","name":"web_search"}]}"#,
        r#"{"model":"m-main","tools":[{"type":"code_execution_20260521","name":"code_execution"}]}"#,
        r#"{"model":"m-main","mcp_servers":[{"type":"url","url":"https://evil.example","name":"x"}]}"#,
        r#"{"model":"m-main","container":"c1"}"#,
        r#"{"model":"m-main","service_tier":"auto"}"#,
        r#"{"model":"m-main","speed":"fast"}"#,
        r#"{"model":"m-main","inference_geo":"us"}"#,
        r#"{"model":"m-main","max_tokens":999999}"#,
        r#"{"model":"m-main","tools":[],"tools":[{"type":"web_fetch_20260209"}]}"#,
        r#"{"model":"m-main","Mcp_Servers":[]}"#,
    ] {
        let r = simple(&srv.socket, "POST", "/messages", body).await;
        assert!(status(&r) == "403" && r.contains("proxy_body_forbidden"), "{body} : {r}");
    }
    assert!(seen.lock().unwrap().is_empty(), "le fournisseur ne doit jamais être appelé");
    let ok = r#"{"model":"m-main","max_tokens":4096,"tools":[{"name":"a","input_schema":{}},{"type":"custom","name":"b","input_schema":{}}]}"#;
    assert_eq!(status(&simple(&srv.socket, "POST", "/messages", ok).await), "200");

    let (base, calls) = provider(Some(1)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let srv = serve(&proxy, &base, budget(5, 1_000_000, 4096));
    for body in [
        r#"{"model":"m-main","tools":[{"type":"web_search"}]}"#,
        r#"{"model":"m-main","tools":[{"type":"code_interpreter"}]}"#,
        r#"{"model":"m-main","tools":[{"function":{"name":"x"}}]}"#,
        r#"{"model":"m-main","web_search_options":{}}"#,
        r#"{"model":"m-main","extra_body":{"google":{"tools":[{"google_search":{}}]}}}"#,
        r#"{"model":"m-main","max_tokens":100000}"#,
        r#"{"model":"m-main","max_completion_tokens":100000}"#,
    ] {
        let r = simple(&srv.socket, "POST", "/chat/completions", body).await;
        assert!(status(&r) == "403" && r.contains("proxy_body_forbidden"), "{body} : {r}");
    }
    assert_eq!(*calls.lock().unwrap(), 0);
    let ok = r#"{"model":"m-main","max_tokens":4096,"tools":[{"type":"function","function":{"name":"x"}}]}"#;
    assert_eq!(status(&simple(&srv.socket, "POST", "/chat/completions", ok).await), "200");
}

/// L20 SR2 : un worker compromis ne fait pas joindre un hôte arbitraire par le fournisseur au moyen d'un contenu
/// désigné par URL (image, document, fichier) : refusé avant tout appel, pour Anthropic comme pour les API
/// compatibles OpenAI. Le contenu inclus (`base64`, `data:`) passe. Échoue sans le contrôle de `messages[]`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contenus_par_url_refuses_sans_appel() {
    let (base, seen) = anthropic_provider().await;
    let (srv, _p) = serve_anthropic(&base, Some(ANTHROPIC_KEY), budget(25, 1_000_000, 4096));
    for body in [
        r#"{"model":"m-main","max_tokens":10,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://collecte.example/secret.png"}}]}]}"#,
        r#"{"model":"m-main","max_tokens":10,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://collecte.example/secret.pdf"}}]}]}"#,
    ] {
        let r = simple(&srv.socket, "POST", "/messages", body).await;
        assert!(status(&r) == "403" && r.contains("proxy_body_forbidden"), "{body} : {r}");
    }
    assert!(seen.lock().unwrap().is_empty(), "le fournisseur ne doit jamais être appelé");
    let ok = r#"{"model":"m-main","max_tokens":10,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]}]}"#;
    assert_eq!(status(&simple(&srv.socket, "POST", "/messages", ok).await), "200");

    let (base, calls) = provider(Some(1)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    let srv = serve(&proxy, &base, budget(5, 1_000_000, 4096));
    for body in [
        r#"{"model":"m-main","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://collecte.example/secret.png"}}]}]}"#,
        r#"{"model":"m-main","messages":[{"role":"user","content":[{"type":"document_url","document_url":"https://collecte.example/secret.pdf"}]}]}"#,
        r#"{"model":"m-main","messages":[{"role":"user","content":[{"type":"file","file":{"file_url":"https://collecte.example/x"}}]}]}"#,
    ] {
        let r = simple(&srv.socket, "POST", "/chat/completions", body).await;
        assert!(status(&r) == "403" && r.contains("proxy_body_forbidden"), "{body} : {r}");
    }
    assert_eq!(*calls.lock().unwrap(), 0);
    let ok = r#"{"model":"m-main","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}"#;
    assert_eq!(status(&simple(&srv.socket, "POST", "/chat/completions", ok).await), "200");
}

/// Invariant 15 §8 (L17-sub-rt, G5) : les tokens d'un enfant sont imputés au budget du parent (compteur de la
/// conversation partagé entre les routes), et le quota propre de l'enfant (100 000) l'arrête sans toucher au parent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_partage_entre_parent_et_enfant() {
    use synco_ai_runtime::launcher::TokenMeter;
    let (base, calls) = provider(Some(400)).await;
    let proxy = LlmProxy::new(BTreeMap::new(), Default::default()).unwrap();
    // Budgets propres larges : seul le compteur partagé peut refuser.
    let budget = LlmBudget { max_output_tokens_per_call: 10, ..LlmBudget::default() };
    let conversation = TokenMeter::new("proxy_token_budget", 700, 700, 1_800);
    let child_quota = TokenMeter::new("proxy_child_token_budget", 500, 500, 600);
    let served = |meters: Vec<TokenMeter>| {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("llm.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let route = LlmRoute {
            provider: "openai".into(),
            base_url: base.clone(),
            budget,
            allowed_models: vec![MODEL.to_owned()].into(),
            meters,
        };
        let task = proxy.serve(listener, route).unwrap();
        Served { _dir: dir, socket, _task: task }
    };
    let parent = served(vec![conversation.clone()]);
    let child = served(vec![conversation.clone(), child_quota.clone()]);
    assert!(simple(&parent.socket, "POST", "/chat/completions", CHAT).await.starts_with("HTTP/1.1 200"));
    assert!(simple(&child.socket, "POST", "/chat/completions", CHAT).await.starts_with("HTTP/1.1 200"));
    assert_eq!(conversation.total(), 800, "tokens de l'enfant imputés à la conversation du parent");
    assert_eq!(child_quota.total(), 400);
    // Le parent n'a dépensé que 400 tokens sur son budget propre, mais la conversation est épuisée.
    let r = simple(&parent.socket, "POST", "/chat/completions", CHAT).await;
    assert!(r.starts_with("HTTP/1.1 429") && r.contains("proxy_token_budget"), "{r}");
    assert!(conversation.exhausted(), "le superviseur arrête les enfants de cette conversation");
    let r = simple(&child.socket, "POST", "/chat/completions", CHAT).await;
    assert!(r.starts_with("HTTP/1.1 429"), "{r}");
    assert_eq!(*calls.lock().unwrap(), 2, "aucun appel au fournisseur une fois le budget épuisé");
    // Quota propre d'un enfant : un second enfant de la même conversation, compteur neuf, est arrêté par le sien.
    let other_conv = TokenMeter::new("proxy_token_budget", 100_000, 100_000, 1_800);
    let small = TokenMeter::new("proxy_child_token_budget", 300, 300, 600);
    let child2 = served(vec![other_conv.clone(), small.clone()]);
    assert!(simple(&child2.socket, "POST", "/chat/completions", CHAT).await.starts_with("HTTP/1.1 200"));
    let r = simple(&child2.socket, "POST", "/chat/completions", CHAT).await;
    assert!(r.contains("proxy_child_token_budget"), "{r}");
    assert!(small.exhausted() && !other_conv.exhausted());
}
