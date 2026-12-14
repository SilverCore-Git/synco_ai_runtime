//! Tests du relais `cdn` : contrôles des en-têtes (vecteurs construits ici), transport simulé (aucun appel réseau
//! réel), quotas, révocation (en cours et au lancement), délais, et le transport de production contre un faux CDN
//! **local**. Toute attente est bornée à 5 s.

use std::sync::atomic::{AtomicUsize, Ordering};

use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};

use super::*;

const ID: &str = "0b7a2d8e-5b1f-4f55-8a33-2e4f5a6b7c8d";
const OTHER: &str = "1c8b3e9f-6c20-4a66-9b44-3f5a6b7c8d9e";
const NOW: u64 = 1_800_000_000;

fn ticket_with(claims: &Value) -> String {
    format!("sct1.vec-1.{}.c2lnbmF0dXJl", synco_e2ee::encoding::b64u(claims.to_string().as_bytes()))
}

fn down(fid: &str, iat: u64, exp: u64) -> String {
    ticket_with(
        &json!({ "op": "down", "tid": "t", "fid": fid, "sub": "u", "iat": iat, "exp": exp, "size": 10, "mtime": "1" }),
    )
}

fn fresh(fid: &str) -> String {
    let now = crate::clock::now_secs();
    down(fid, now, now.saturating_add(60))
}

async fn within<T>(what: &str, fut: impl std::future::Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(5), fut).await {
        Ok(v) => v,
        Err(_) => panic!("délai de 5 s dépassé : {what}"),
    }
}

// ---------------------------------------------------------------------------
// Contrôles purs
// ---------------------------------------------------------------------------

#[test]
fn chemin_d_objet_exact() {
    assert_eq!(object_id(&format!("/v1/files/{ID}")), Some(ID));
    for bad in [
        "",
        "/v1/files/",
        "/v1/files/..",
        "/v1/files/../etc/passwd",
        &format!("/v1/files/{ID}/x"),
        &format!("/v1/files/{ID}?x=1"),
        &format!("/v1/files/{}", ID.to_uppercase()),
        &format!("/v1/files/{}", ID.replace('-', "")),
        &format!("/v1/uploads/{ID}"),
        &format!("//v1/files/{ID}"),
        &format!("https://cdn.example/v1/files/{ID}"),
        &format!("/v1/files/{ID}%2f"),
    ] {
        assert_eq!(object_id(bad), None, "{bad}");
    }
}

#[test]
fn tickets_down_de_cet_objet_seulement() {
    assert!(ticket_allowed(&down(ID, NOW, NOW + 60), ID, NOW), "valide");
    assert!(ticket_allowed(&down(ID, NOW, NOW + 60), ID, NOW + 59), "jusqu'à l'expiration");
    // Autre objet, autre opération, expiré, vie trop longue, forme.
    assert!(!ticket_allowed(&down(OTHER, NOW, NOW + 60), ID, NOW), "autre objet");
    let up = ticket_with(&json!({ "op": "up", "fid": ID, "iat": NOW, "exp": NOW + 60 }));
    assert!(!ticket_allowed(&up, ID, NOW), "ticket d'envoi");
    assert!(!ticket_allowed(&down(ID, NOW, NOW + 60), ID, NOW + 60), "expiré");
    assert!(!ticket_allowed(&down(ID, NOW - 900, NOW), ID, NOW + 1), "expiré depuis longtemps");
    assert!(ticket_allowed(&down(ID, NOW, NOW + MAX_TICKET_LIFETIME_SECS), ID, NOW));
    assert!(!ticket_allowed(&down(ID, NOW, NOW + MAX_TICKET_LIFETIME_SECS + 1), ID, NOW), "vie de 15 min");
    let good = down(ID, NOW, NOW + 60);
    for bad in [
        String::new(),
        good.replacen("sct1", "srt1", 1),
        good.replacen("sct1", "sct2", 1),
        format!("{good}.extra"),
        good.replace('.', "!"),
        format!("{good} "),
        "sct1..".to_owned(),
        "sct1.vec-1.%%%.c2ln".to_owned(),
        "sct1.vec-1.e30.c2ln".to_owned(),
        format!("sct1.vec-1.{}.sig", synco_e2ee::encoding::b64u(b"pas du json")),
        format!("sct1.vec-1.{}.", synco_e2ee::encoding::b64u(b"{}")),
        format!("sct1.k.{}.sig", "A".repeat(TICKET_MAX_LEN)),
    ] {
        assert!(!ticket_allowed(&bad, ID, NOW), "{bad:.60}");
    }
}

#[test]
fn configuration_du_cdn() {
    let ok = |url: &str| CdnSettings { base_url: Some(url.to_owned()), ..CdnSettings::default() };
    assert!(validate_settings(&CdnSettings::default()).is_ok(), "sans CDN : aucun relais");
    assert!(validate_settings(&ok("https://cdn.example.org")).is_ok());
    assert!(validate_settings(&ok("https://cdn.example.org/")).is_ok());
    for bad in [
        "http://cdn.example.org",
        "https://cdn.example.org:8443",
        "https://cdn.example.org/v1",
        "https://cdn.example.org/?a=1",
        "https://user:pw@cdn.example.org",
        "https://localhost",
        "https://cdn.internal", // check-secrets:allow (nom refusé par le test)
        "https://127.0.0.1",
        "https://192.168.1.10", // check-secrets:allow (adresse refusée par le test)
        "https://[::1]",
        "cdn.example.org",
        "",
    ] {
        assert!(validate_settings(&ok(bad)).is_err(), "{bad}");
    }
    let q =
        |per_window, per_worker| CdnSettings { quotas: CdnQuotas { per_window, per_worker }, ..CdnSettings::default() };
    assert!(validate_settings(&q(0, 10)).is_err() && validate_settings(&q(10, 0)).is_err());
    assert!(validate_settings(&q(100_001, 10)).is_err());
}

// ---------------------------------------------------------------------------
// Relais sur un socket Unix, transport simulé
// ---------------------------------------------------------------------------

type Reply = Result<Bytes, CdnFailure>;

/// Transport simulé : enregistre (chemin, ticket, borne) ; réponse fixe ou attente infinie.
struct FakeCdn {
    reply: Reply,
    hang: bool,
    calls: Mutex<Vec<(String, String, usize)>>,
    count: AtomicUsize,
}

impl FakeCdn {
    fn new(reply: Reply) -> Arc<Self> {
        Arc::new(Self { reply, hang: false, calls: Mutex::new(Vec::new()), count: AtomicUsize::new(0) })
    }
    fn hanging() -> Arc<Self> {
        Arc::new(Self {
            reply: Ok(Bytes::new()),
            hang: true,
            calls: Mutex::new(Vec::new()),
            count: AtomicUsize::new(0),
        })
    }
    fn calls(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

impl CdnTransport for FakeCdn {
    fn get(&self, path: String, ticket: Zeroizing<String>, max: usize) -> BoxFuture<'_, Result<Bytes, CdnFailure>> {
        lock(&self.calls).push((path, ticket.as_str().to_owned(), max));
        self.count.fetch_add(1, Ordering::SeqCst);
        let hang = self.hang;
        let reply = self.reply.clone();
        Box::pin(async move {
            if hang {
                std::future::pending::<()>().await;
            }
            reply
        })
    }
}

struct Reqst<'a> {
    method: &'a str,
    uri: &'a str,
    headers: Vec<(&'a str, String)>,
    body: &'a str,
}

fn get_object(object: &str, ticket: &str) -> Reqst<'static> {
    Reqst {
        method: "GET",
        uri: "/object",
        headers: vec![(OBJECT_HEADER, format!("/v1/files/{object}")), (TICKET_HEADER, ticket.to_owned())],
        body: "",
    }
}

async fn send(socket: &std::path::Path, r: Reqst<'_>) -> (u16, Option<String>, Value, Bytes) {
    let stream = tokio::net::UnixStream::connect(socket).await.expect("connexion");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.expect("http");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut b = hyper::Request::builder().method(r.method).uri(r.uri).header("host", "cdn-relay");
    for (k, v) in r.headers {
        b = b.header(k, v);
    }
    let req = b.body(Full::new(Bytes::from(r.body.to_owned()))).expect("requête");
    let resp = sender.send_request(req).await.expect("réponse");
    let status = resp.status().as_u16();
    let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).map(str::to_owned);
    let bytes = resp.into_body().collect().await.expect("corps").to_bytes();
    (status, ct, serde_json::from_slice(&bytes).unwrap_or(Value::Null), bytes)
}

fn proxy_with(t: &Arc<FakeCdn>, quotas: CdnQuotas, total: Duration) -> Arc<CdnProxy> {
    let dynamic: Arc<dyn CdnTransport> = t.clone();
    CdnProxy::with_parts(quotas, dynamic, total)
}

fn serve_on(
    proxy: &Arc<CdnProxy>,
    dir: &std::path::Path,
    name: &str,
    route: CdnRoute,
) -> (PathBuf, tokio::task::JoinHandle<()>) {
    let socket = dir.join(name);
    let listener = tokio::net::UnixListener::bind(&socket).expect("socket");
    let task = proxy.serve(listener, socket.clone(), route);
    (socket, task)
}

#[tokio::test]
async fn aller_retour_et_requetes_refusees_sans_appel_sortant() {
    let t = FakeCdn::new(Ok(Bytes::from_static(b"octets chiffres")));
    let proxy = proxy_with(&t, CdnQuotas::default(), TOTAL_TIMEOUT);
    let dir = tempfile::tempdir().expect("dossier");
    let (socket, _task) = serve_on(&proxy, dir.path(), CDN_SOCKET_NAME, CdnRoute::new("u1", 60));

    let ticket = fresh(ID);
    let (status, ct, _, bytes) = send(&socket, get_object(ID, &ticket)).await;
    assert_eq!(status, 200);
    assert_eq!(ct.as_deref(), Some("application/octet-stream"));
    assert_eq!(bytes.as_ref(), b"octets chiffres");
    assert_eq!(lock(&t.calls).as_slice(), [(format!("/v1/files/{ID}"), ticket.clone(), MAX_OBJECT_BYTES)]);

    let before = t.calls();
    let good = fresh(ID);
    let other_ticket = fresh(OTHER);
    let mut cases: Vec<(&str, Reqst<'_>, u16)> = Vec::new();
    cases.push(("chemin inconnu", Reqst { uri: "/autre", ..get_object(ID, &good) }, 404));
    cases.push(("requête dans l'URL", Reqst { uri: "/object?x=1", ..get_object(ID, &good) }, 404));
    cases.push(("méthode POST", Reqst { method: "POST", ..get_object(ID, &good) }, 405));
    cases.push(("corps", Reqst { body: "x", ..get_object(ID, &good) }, 400));
    cases.push((
        "sans ticket",
        Reqst { headers: vec![(OBJECT_HEADER, format!("/v1/files/{ID}"))], ..get_object(ID, &good) },
        400,
    ));
    cases.push(("sans objet", Reqst { headers: vec![(TICKET_HEADER, good.clone())], ..get_object(ID, &good) }, 400));
    cases.push(("ticket d'un autre objet", get_object(ID, &other_ticket), 400));
    cases.push((
        "objet hors /v1/files",
        Reqst {
            headers: vec![(OBJECT_HEADER, format!("/v1/uploads/{ID}")), (TICKET_HEADER, good.clone())],
            ..get_object(ID, &good)
        },
        400,
    ));
    cases.push((
        "URL absolue",
        Reqst {
            headers: vec![
                (OBJECT_HEADER, format!("https://evil.example/v1/files/{ID}")),
                (TICKET_HEADER, good.clone()),
            ],
            ..get_object(ID, &good)
        },
        400,
    ));
    cases.push((
        "traversée",
        Reqst {
            headers: vec![(OBJECT_HEADER, "/v1/files/../../etc".into()), (TICKET_HEADER, good.clone())],
            ..get_object(ID, &good)
        },
        400,
    ));
    cases.push(("ticket expiré", get_object(ID, &down(ID, 1, 61)), 400));
    cases.push((
        "deux tickets",
        Reqst {
            headers: vec![
                (OBJECT_HEADER, format!("/v1/files/{ID}")),
                (TICKET_HEADER, good.clone()),
                (TICKET_HEADER, good.clone()),
            ],
            ..get_object(ID, &good)
        },
        400,
    ));
    for (name, req, expected) in cases {
        let (status, _, v, _) = send(&socket, req).await;
        assert_eq!((name, status, v["error"].as_str()), (name, expected, Some("cdn_refused")));
    }
    assert_eq!(t.calls(), before, "aucun appel sortant pour une requête refusée");
}

#[tokio::test]
async fn echecs_du_cdn_rendus_au_worker() {
    let dir = tempfile::tempdir().expect("dossier");
    for (i, (failure, status, code, cdn_status)) in [
        (CdnFailure::TooLarge, 413, "cdn_too_large", None),
        (CdnFailure::Timeout, 504, "cdn_timeout", None),
        (CdnFailure::Status(404), 502, "cdn_status", Some(404)),
        (CdnFailure::Status(409), 502, "cdn_status", Some(409)),
        (CdnFailure::Unreachable, 502, "cdn_status", None),
    ]
    .into_iter()
    .enumerate()
    {
        let t = FakeCdn::new(Err(failure));
        let proxy = proxy_with(&t, CdnQuotas::default(), TOTAL_TIMEOUT);
        let (socket, _task) = serve_on(&proxy, dir.path(), &format!("f{i}.sock"), CdnRoute::new("u1", 60));
        let (s, _, v, _) = send(&socket, get_object(ID, &fresh(ID))).await;
        assert_eq!((s, v["error"].as_str(), v["status"].as_u64()), (status, Some(code), cdn_status), "{failure:?}");
    }
}

#[tokio::test]
async fn delai_total_borne() {
    let t = FakeCdn::hanging();
    let proxy = proxy_with(&t, CdnQuotas::default(), Duration::from_millis(150));
    let dir = tempfile::tempdir().expect("dossier");
    let (socket, _task) = serve_on(&proxy, dir.path(), CDN_SOCKET_NAME, CdnRoute::new("u1", 60));
    let (status, _, v, _) =
        within("le délai total n'a pas coupé la lecture", send(&socket, get_object(ID, &fresh(ID)))).await;
    assert_eq!((status, v["error"].as_str()), (504, Some("cdn_timeout")));
    assert_eq!(t.calls(), 1);
}

#[tokio::test]
async fn quotas_par_fenetre_et_par_worker() {
    let t = FakeCdn::new(Ok(Bytes::from_static(b"x")));
    let proxy = proxy_with(&t, CdnQuotas { per_window: 2, per_worker: 3 }, TOTAL_TIMEOUT);
    let dir = tempfile::tempdir().expect("dossier");
    let (socket, _task) = serve_on(&proxy, dir.path(), CDN_SOCKET_NAME, CdnRoute::new("u1", 1));
    let ticket = fresh(ID);
    for _ in 0..2 {
        assert_eq!(send(&socket, get_object(ID, &ticket)).await.0, 200);
    }
    let (status, _, v, _) = send(&socket, get_object(ID, &ticket)).await;
    assert_eq!((status, v["error"].as_str()), (429, Some("cdn_refused")), "fenêtre pleine");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(send(&socket, get_object(ID, &ticket)).await.0, 200, "nouvelle fenêtre");
    let (status, _, v, _) = send(&socket, get_object(ID, &ticket)).await;
    assert_eq!((status, v["error"].as_str()), (429, Some("cdn_refused")), "plafond du worker");
    assert_eq!(t.calls(), 3, "aucun appel sortant au-delà du quota");
    // Une requête mal formée ne consomme rien (déjà refusée avant les quotas) ; un autre worker a ses propres quotas.
    let (socket2, _task2) = serve_on(&proxy, dir.path(), "w2.sock", CdnRoute::new("u2", 1));
    assert_eq!(send(&socket2, get_object(ID, &ticket)).await.0, 200);
}

#[tokio::test]
async fn sans_place_la_connexion_recoit_429() {
    let t = FakeCdn::new(Ok(Bytes::from_static(b"x")));
    let proxy = proxy_with(&t, CdnQuotas::default(), TOTAL_TIMEOUT);
    let dir = tempfile::tempdir().expect("dossier");
    let (socket, _task) = serve_on(&proxy, dir.path(), CDN_SOCKET_NAME, CdnRoute::new("u1", 60));
    let mut held = Vec::new();
    for _ in 0..CONNECTIONS_PER_WORKER {
        held.push(tokio::net::UnixStream::connect(&socket).await.expect("connexion"));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (status, _, v, _) =
        within("connexion sans place ni refusée ni fermée", send(&socket, get_object(ID, &fresh(ID)))).await;
    assert_eq!((status, v["error"].as_str()), (429, Some("cdn_refused")));
    assert_eq!(t.calls(), 0);
    drop(held);
}

#[tokio::test]
async fn des_workers_inactifs_ne_gardent_aucune_place() {
    let t = FakeCdn::new(Ok(Bytes::from_static(b"x")));
    let proxy = proxy_with(&t, CdnQuotas::default(), TOTAL_TIMEOUT);
    let dir = tempfile::tempdir().expect("dossier");
    let mut idle = Vec::new();
    for i in 0..CONNECTIONS_PER_RUNTIME {
        idle.push(serve_on(&proxy, dir.path(), &format!("w{i}.sock"), CdnRoute::new(format!("u{i}"), 60)));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (socket, _task) = serve_on(&proxy, dir.path(), "w9.sock", CdnRoute::new("u9", 60));
    let served = within("le 9e worker n'est pas servi", send(&socket, get_object(ID, &fresh(ID)))).await;
    assert_eq!(served.0, 200, "le 9e worker est servi");
}

#[tokio::test]
async fn revocation_coupe_la_lecture_en_cours_et_ferme_le_socket() {
    let t = FakeCdn::hanging();
    let proxy = proxy_with(&t, CdnQuotas::default(), Duration::from_secs(30));
    let dir = tempfile::tempdir().expect("dossier");
    let (socket, task) = serve_on(&proxy, dir.path(), CDN_SOCKET_NAME, CdnRoute::new("u1", 60));
    let (other, other_task) = serve_on(&proxy, dir.path(), "autre.sock", CdnRoute::new("u2", 60));
    let ticket = fresh(ID);
    let s2 = socket.clone();
    let in_flight = tokio::spawn(async move { send(&s2, get_object(ID, &fresh(ID))).await });
    within("la lecture n'est pas partie", async {
        while t.calls() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(proxy.revoke_user("inconnu"), 0);
    assert_eq!(proxy.revoke_user("u1"), 1);
    let (status, _, v, _) = within("la lecture en cours n'a pas été coupée", in_flight).await.expect("tâche");
    assert_eq!((status, v["error"].as_str()), (503, Some("cdn_refused")));
    within("la révocation n'a pas arrêté le socket", task).await.expect("tâche");
    assert!(tokio::net::UnixStream::connect(&socket).await.is_err(), "connexions suivantes refusées");
    // L'autre utilisateur n'est pas touché.
    assert!(!other_task.is_finished());
    let calls = t.calls();
    let r = within("socket d'un autre utilisateur", async {
        tokio::time::timeout(Duration::from_millis(300), send(&other, get_object(ID, &ticket))).await
    })
    .await;
    assert!(r.is_err(), "lecture de u2 en cours (transport suspendu), non révoquée");
    assert_eq!(t.calls(), calls.saturating_add(1));
}

#[tokio::test]
async fn revocation_pendant_le_lancement() {
    let t = FakeCdn::new(Ok(Bytes::from_static(b"x")));
    let proxy = proxy_with(&t, CdnQuotas::default(), TOTAL_TIMEOUT);
    let dir = tempfile::tempdir().expect("dossier");
    // Route décidée, puis délégation révoquée avant que le socket ne soit servi.
    let decided = CdnRoute::new("u1", 60);
    assert_eq!(proxy.revoke_user("u1"), 0, "aucun socket encore enregistré");
    let socket = dir.path().join("a.sock");
    let listener = tokio::net::UnixListener::bind(&socket).expect("socket");
    within("socket servi malgré la révocation pendant le lancement", proxy.serve(listener, socket.clone(), decided))
        .await
        .expect("tâche");
    assert!(!socket.exists(), "socket retiré");
    assert!(tokio::net::UnixStream::connect(&socket).await.is_err());
    // Route décidée APRÈS la révocation (nouvelle délégation) : servie ; un autre utilisateur n'est pas touché.
    for (name, user) in [("b.sock", "u1"), ("c.sock", "u2")] {
        let (socket, _task) = serve_on(&proxy, dir.path(), name, CdnRoute::new(user, 60));
        let (status, ..) = within("socket réactivé non servi", send(&socket, get_object(ID, &fresh(ID)))).await;
        assert_eq!(status, 200, "{name}");
    }
}

// ---------------------------------------------------------------------------
// Transport de production contre un faux CDN local
// ---------------------------------------------------------------------------

async fn local_server(app: axum::Router) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("écoute");
    let addr = l.local_addr().expect("adresse");
    tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });
    addr
}

use std::net::SocketAddr;

fn plain_client() -> reqwest::Client {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).no_proxy().build().expect("client")
}

#[tokio::test]
async fn transport_de_production_borne_les_corps_et_ne_suit_aucune_redirection() {
    let seen: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::default();
    let s2 = Arc::clone(&seen);
    let big = vec![7u8; MAX_OBJECT_BYTES + 1];
    let exact = vec![9u8; MAX_OBJECT_BYTES];
    let app = axum::Router::new()
        .route(
            &format!("/v1/files/{ID}"),
            axum::routing::get(move |h: axum::http::HeaderMap| {
                let s2 = Arc::clone(&s2);
                let exact = exact.clone();
                async move {
                    lock(&s2).push(
                        h.iter()
                            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or_default().to_owned()))
                            .collect(),
                    );
                    ([(header::CONTENT_TYPE, "application/octet-stream"), (header::SET_COOKIE, "s=1")], exact)
                }
            }),
        )
        .route(
            &format!("/v1/files/{OTHER}"),
            axum::routing::get(move || {
                let big = big.clone();
                async move { big }
            }),
        )
        .route(
            "/v1/files/2d9c4f0a-7d31-4b77-8c55-4a6b7c8d9eaf",
            axum::routing::get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/v1/files/x")]) }),
        )
        .route(
            "/v1/files/3e0d5a1b-8e42-4c88-9d66-5b7c8d9eafb0",
            axum::routing::get(|| async { (StatusCode::CONFLICT, "file_changed") }),
        );
    let addr = local_server(app).await;
    let cdn = ReqwestCdn { base: format!("http://{addr}"), client: plain_client() };
    let ticket = || Zeroizing::new("sct1.k.cA.c2ln".to_owned());

    let ok = cdn.get(format!("/v1/files/{ID}"), ticket(), MAX_OBJECT_BYTES).await.expect("lecture");
    assert_eq!(ok.len(), MAX_OBJECT_BYTES, "objet à la borne exacte admis");
    {
        let h = lock(&seen);
        let h = h.first().expect("requête");
        assert_eq!(h.get("authorization").map(String::as_str), Some("Bearer sct1.k.cA.c2ln"));
        assert_eq!(h.get("accept-encoding").map(String::as_str), Some("identity"));
        for name in ["cookie", "referer", "origin"] {
            assert!(!h.contains_key(name), "{name}");
        }
    }
    assert_eq!(
        cdn.get(format!("/v1/files/{OTHER}"), ticket(), MAX_OBJECT_BYTES).await.err(),
        Some(CdnFailure::TooLarge),
        "un octet de trop"
    );
    assert_eq!(
        cdn.get("/v1/files/2d9c4f0a-7d31-4b77-8c55-4a6b7c8d9eaf".to_owned(), ticket(), MAX_OBJECT_BYTES).await.err(),
        Some(CdnFailure::Status(302)),
        "aucune redirection suivie"
    );
    assert_eq!(
        cdn.get("/v1/files/3e0d5a1b-8e42-4c88-9d66-5b7c8d9eafb0".to_owned(), ticket(), MAX_OBJECT_BYTES).await.err(),
        Some(CdnFailure::Status(409))
    );
    let dead = ReqwestCdn { base: "http://127.0.0.1:1".to_owned(), client: plain_client() };
    assert_eq!(
        dead.get(format!("/v1/files/{ID}"), ticket(), MAX_OBJECT_BYTES).await.err(),
        Some(CdnFailure::Unreachable)
    );
}

#[test]
fn client_de_production_https_seulement() {
    let cdn = ReqwestCdn::new("https://cdn.example.org/").expect("client");
    assert_eq!(cdn.base, "https://cdn.example.org");
    assert!(CdnProxy::from_settings(&CdnSettings::default()).expect("sans CDN").is_none());
}

/// Lit jusqu'à la fermeture par le relais (EOF ou erreur), bornée à 5 s.
async fn closed_by_proxy(stream: &mut tokio::net::UnixStream) {
    use tokio::io::AsyncReadExt as _;
    let mut buf = [0u8; 64];
    within("connexion non fermée par le relais", async {
        while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
    })
    .await;
}

#[tokio::test]
async fn connexions_muettes_fermees_et_places_rendues() {
    let t = FakeCdn::new(Ok(Bytes::from_static(b"x")));
    let proxy = proxy_with(&t, CdnQuotas::default(), TOTAL_TIMEOUT);
    let dir = tempfile::tempdir().expect("dossier");
    let (socket, _task) = serve_on(&proxy, dir.path(), CDN_SOCKET_NAME, CdnRoute::new("u1", 60));
    let mut mute = Vec::new();
    for _ in 0..CONNECTIONS_PER_WORKER {
        mute.push(tokio::net::UnixStream::connect(&socket).await.expect("connexion"));
    }
    for s in &mut mute {
        closed_by_proxy(s).await;
    }
    let (status, ..) = within("place non rendue", send(&socket, get_object(ID, &fresh(ID)))).await;
    assert_eq!(status, 200, "places rendues après la fermeture des connexions muettes");
}

#[tokio::test]
async fn connexion_a_corps_promis_fermee_a_la_duree_de_vie_maximale() {
    use tokio::io::AsyncWriteExt as _;
    let t = FakeCdn::new(Ok(Bytes::from_static(b"x")));
    let proxy = proxy_with(&t, CdnQuotas::default(), Duration::from_millis(100));
    let dir = tempfile::tempdir().expect("dossier");
    let (socket, _task) = serve_on(&proxy, dir.path(), CDN_SOCKET_NAME, CdnRoute::new("u1", 60));
    let mut slow = Vec::new();
    for _ in 0..CONNECTIONS_PER_WORKER {
        let mut s = tokio::net::UnixStream::connect(&socket).await.expect("connexion");
        s.write_all(b"GET /object HTTP/1.1\r\nhost: x\r\ncontent-length: 100\r\n\r\n").await.expect("écriture");
        slow.push(s);
    }
    for s in &mut slow {
        closed_by_proxy(s).await;
    }
    let (status, ..) = within("place non rendue", send(&socket, get_object(ID, &fresh(ID)))).await;
    assert_eq!(status, 200);
}
