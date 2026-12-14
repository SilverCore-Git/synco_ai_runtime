//! Appels du worker vers l'API, tous par `signed_request` (docs/plan/04 §4.2, §4.3, §5) : le
//! superviseur signe, le worker n'a aucune clé du runtime (mesure 7).

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use runtime_protocol::pipe::HttpMethod;
use serde_json::Value;

use crate::link::{Link, LinkError};

/// Réponse de l'API.
#[derive(Clone)]
pub struct ApiResponse {
    /// Statut HTTP (`0` : relais en échec).
    pub status: u16,
    /// Corps JSON (`Null` s'il est vide ou illisible).
    pub body: Value,
    /// Code `relay_*` si `status = 0`.
    pub relay_error: Option<String>,
    /// `retry-after` de l'API (secondes), s'il est présent.
    pub retry_after: Option<u64>,
}

impl core::fmt::Debug for ApiResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApiResponse").field("status", &self.status).field("code", &self.code()).finish_non_exhaustive()
    }
}

impl ApiResponse {
    /// 2xx.
    #[must_use]
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Code machine : `{"error":"<code>"}` de l'API, ou code `relay_*`.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.relay_error.as_deref().or_else(|| self.body.get("error").and_then(Value::as_str))
    }
}

/// Client de l'API pour **la** conversation du worker.
#[derive(Debug, Clone)]
pub struct Api {
    link: Link,
    session_id: String,
    /// Sous-agent : liste fermée appliquée **avant** tout envoi ([`ChildScope`]).
    scope: Option<Arc<ChildScope>>,
}

/// Refus local d'une route hors de la liste fermée d'un enfant : la requête ne part jamais (le superviseur tuerait
/// l'enfant, 06 §4.4).
pub const CHILD_ROUTE_REFUSED: &str = "child_route_forbidden";
/// Ressource hors des `refs` de l'enfant (15 §2.4 règle 5) : refus local, comme l'API le ferait.
pub const KEY_NOT_DELEGATED: &str = "key_not_delegated";
/// Corps d'une requête d'enfant trop grand pour une seule partie (le superviseur n'en accepte qu'une).
pub const CHILD_BODY_TOO_LARGE: &str = "child_body_too_large";

/// Périmètre d'un sous-agent (06 §4.4, 15 §2.4) : copie, côté worker, de la liste fermée du superviseur
/// (`children::route_verdict`). Défense en profondeur : l'enfant filtre ses identifiants sur ses `refs` **avant**
/// toute requête et rend `key_not_delegated` au modèle, au lieu d'émettre une requête qui le ferait tuer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChildScope {
    /// Conversation du parent.
    pub session_id: String,
    /// Profil `synco` (seul à lire des données E2EE).
    pub synco: bool,
    /// Salons des `refs`.
    pub threads: HashSet<String>,
    /// Espaces des `refs`.
    pub spaces: HashSet<String>,
    /// Relais `cdn` monté.
    pub cdn: bool,
    /// Fournisseur `gateway` (ticket LLM permis).
    pub gateway: bool,
    /// Outils remis à l'enfant (exécutables par `…/tools/<name>/execute`).
    pub tools: BTreeSet<String>,
}

impl ChildScope {
    /// `Ok` si la requête est dans la liste fermée, sinon le code du refus local.
    ///
    /// # Errors
    /// [`CHILD_ROUTE_REFUSED`] hors liste ; [`KEY_NOT_DELEGATED`] pour une ressource hors des `refs` ;
    /// [`CHILD_BODY_TOO_LARGE`] au-delà d'une partie.
    pub fn check(&self, method: HttpMethod, path: &str, body: &[u8]) -> Result<(), &'static str> {
        if body.len() > runtime_protocol::pipe::RELAY_CHUNK_BYTES {
            return Err(CHILD_BODY_TOO_LARGE);
        }
        let plain = !path.contains("..")
            && !path.contains("//")
            && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_:.?=&".contains(&b));
        let Some(rest) = path.strip_prefix(PREFIX).and_then(|r| r.strip_prefix('/')).filter(|_| plain) else {
            return Err(CHILD_ROUTE_REFUSED);
        };
        let (route, query) = rest.split_once('?').unwrap_or((rest, ""));
        let segs: Vec<&str> = route.split('/').collect();
        if segs.iter().any(|x| x.is_empty() || *x == ".") {
            return Err(CHILD_ROUTE_REFUSED);
        }
        let sid = self.session_id.as_str();
        let id_ok = |x: &str| runtime_protocol::ids::is_identifier(x);
        let covered = |ok: bool| if ok { Ok(()) } else { Err(KEY_NOT_DELEGATED) };
        match (method, segs.as_slice()) {
            (HttpMethod::Get, ["conversations", s, "tools"]) if *s == sid && query.is_empty() && body.is_empty() => {
                Ok(())
            }
            (HttpMethod::Post, ["conversations", s, "tools", name, "execute"])
                if *s == sid && query.is_empty() && self.tools.contains(*name) && execute_body_ok(body) =>
            {
                Ok(())
            }
            (HttpMethod::Get, ["e2ee", "threads", id, "messages"]) if self.synco && id_ok(id) && body.is_empty() => {
                covered(self.threads.contains(*id))
            }
            (HttpMethod::Get, ["e2ee", "messages", id]) if self.synco && id_ok(id) && body.is_empty() => {
                covered(!self.threads.is_empty())
            }
            (HttpMethod::Post, ["e2ee", "files", id, "download"]) if self.synco && id_ok(id) && query.is_empty() => {
                covered(self.cdn && !self.spaces.is_empty())
            }
            (HttpMethod::Get, ["e2ee", "search-index", "workspace", id])
                if self.synco && id_ok(id) && query.is_empty() && body.is_empty() =>
            {
                covered(self.spaces.contains(*id))
            }
            (HttpMethod::Post, ["tickets", "llm"]) if self.gateway && query.is_empty() => Ok(()),
            _ => Err(CHILD_ROUTE_REFUSED),
        }
    }
}

/// Corps d'exécution d'un enfant : **exactement** `{ leaseEpoch, args }` (jamais `plan`, `argsRefs`, `refs`).
fn execute_body_ok(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .as_ref()
        .and_then(Value::as_object)
        .is_some_and(|o| o.len() == 2 && o.contains_key("leaseEpoch") && o.contains_key("args"))
}

/// Préfixe du canal.
pub const PREFIX: &str = "/api/runtime/v1";

impl Api {
    /// Client pour `session_id`.
    #[must_use]
    pub fn new(link: Link, session_id: &str) -> Self {
        Self { link, session_id: session_id.to_owned(), scope: None }
    }

    /// Client d'un sous-agent : toute requête hors de `scope` est refusée localement, sans envoi.
    #[must_use]
    pub fn with_child_scope(mut self, scope: ChildScope) -> Self {
        self.scope = Some(Arc::new(scope));
        self
    }

    /// Liaison sous-jacente.
    #[must_use]
    pub const fn link(&self) -> &Link {
        &self.link
    }

    /// Chemin d'une route de la conversation.
    #[must_use]
    pub fn conv_path(&self, suffix: &str) -> String {
        format!("{PREFIX}/conversations/{}{suffix}", self.session_id)
    }

    /// Requête brute ; `x-synco-auth` toujours présent (toutes les routes du worker sont S+A).
    pub async fn call(&self, method: HttpMethod, path: &str, body: Option<&Value>) -> Result<ApiResponse, LinkError> {
        self.call_inner(None, method, path, body).await
    }

    /// [`Self::call`] sous l'identifiant `id` (un sous-agent passe l'identifiant de l'appel d'outil, repris par le
    /// superviseur comme `toolCallId`).
    pub async fn call_as(
        &self,
        id: &str,
        method: HttpMethod,
        path: &str,
        body: Option<&Value>,
    ) -> Result<ApiResponse, LinkError> {
        self.call_inner(Some(id), method, path, body).await
    }

    async fn call_inner(
        &self,
        id: Option<&str>,
        method: HttpMethod,
        path: &str,
        body: Option<&Value>,
    ) -> Result<ApiResponse, LinkError> {
        let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
        if let Some(scope) = &self.scope
            && let Err(code) = scope.check(method, path, &bytes)
        {
            return Ok(ApiResponse {
                status: 403,
                body: serde_json::json!({ "error": code }),
                relay_error: None,
                retry_after: None,
            });
        }
        let r = match id {
            Some(id) => self.link.request_as(id, method, path, &bytes, true).await?,
            None => self.link.request(method, path, &bytes, true).await?,
        };
        let body = if r.body.is_empty() { Value::Null } else { serde_json::from_slice(&r.body).unwrap_or(Value::Null) };
        Ok(ApiResponse { status: r.status, body, relay_error: r.error, retry_after: r.retry_after })
    }

    /// Requête sur une route de la conversation.
    pub async fn conv(&self, method: HttpMethod, suffix: &str, body: Option<&Value>) -> Result<ApiResponse, LinkError> {
        let path = self.conv_path(suffix);
        self.call(method, &path, body).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> ChildScope {
        ChildScope {
            session_id: "s1".into(),
            synco: true,
            threads: ["t1".to_owned()].into_iter().collect(),
            spaces: ["w1".to_owned()].into_iter().collect(),
            cdn: false,
            gateway: false,
            tools: ["list_spaces".to_owned()].into_iter().collect(),
        }
    }

    /// Hypothèse 2 de la relecture L17-sub-rt-1 : identifiants filtrés sur les `refs` avant toute requête.
    #[test]
    fn liste_fermee_de_l_enfant() {
        let s = scope();
        let p = |r: &str| format!("{PREFIX}{r}");
        let exec = br#"{"leaseEpoch":3,"args":{}}"#;
        assert_eq!(s.check(HttpMethod::Get, &p("/conversations/s1/tools"), b""), Ok(()));
        assert_eq!(s.check(HttpMethod::Post, &p("/conversations/s1/tools/list_spaces/execute"), exec), Ok(()));
        // Corps d'exécution : exactement `{ leaseEpoch, args }`.
        for body in [&br#"{"leaseEpoch":3}"#[..], br#"{"leaseEpoch":3,"args":{},"plan":{}}"#, b"[]"] {
            let r = s.check(HttpMethod::Post, &p("/conversations/s1/tools/list_spaces/execute"), body);
            assert_eq!(r, Err(CHILD_ROUTE_REFUSED));
        }
        assert_eq!(
            s.check(HttpMethod::Post, &p("/conversations/s1/tools/delete_task/execute"), exec),
            Err(CHILD_ROUTE_REFUSED)
        );
        assert_eq!(s.check(HttpMethod::Get, &p("/e2ee/threads/t1/messages?limit=5"), b""), Ok(()));
        assert_eq!(s.check(HttpMethod::Get, &p("/e2ee/threads/t2/messages?limit=5"), b""), Err(KEY_NOT_DELEGATED));
        assert_eq!(s.check(HttpMethod::Get, &p("/e2ee/messages/m1?limit=0"), b""), Ok(()));
        assert_eq!(s.check(HttpMethod::Get, &p("/e2ee/search-index/workspace/w1"), b""), Ok(()));
        assert_eq!(s.check(HttpMethod::Get, &p("/e2ee/search-index/workspace/w2"), b""), Err(KEY_NOT_DELEGATED));
        // Fichier sans `cdn` : refusé localement.
        assert_eq!(s.check(HttpMethod::Post, &p("/e2ee/files/f1/download"), b"{}"), Err(KEY_NOT_DELEGATED));
        // `/e2ee/messages/:id` sans aucun `thread:` dans les `refs`.
        let no_threads = ChildScope { threads: HashSet::new(), ..scope() };
        assert_eq!(no_threads.check(HttpMethod::Get, &p("/e2ee/messages/m1"), b""), Err(KEY_NOT_DELEGATED));
        // Fichier avec `cdn` mais sans `space:`.
        let no_space = ChildScope { cdn: true, spaces: HashSet::new(), ..scope() };
        assert_eq!(no_space.check(HttpMethod::Post, &p("/e2ee/files/f1/download"), b"{}"), Err(KEY_NOT_DELEGATED));
        let cdn = ChildScope { cdn: true, ..scope() };
        assert_eq!(cdn.check(HttpMethod::Post, &p("/e2ee/files/f1/download"), b"{}"), Ok(()));
        // Jamais : historique, statut, bail, boîte, plans, écritures e2ee, annuaire, autre conversation.
        for (m, r) in [
            (HttpMethod::Get, "/conversations/s1"),
            (HttpMethod::Put, "/conversations/s1/transcript"),
            (HttpMethod::Post, "/conversations/s1/status"),
            (HttpMethod::Post, "/conversations/s1/lease"),
            (HttpMethod::Get, "/conversations/s1/inbox"),
            (HttpMethod::Post, "/conversations/s1/plans"),
            (HttpMethod::Get, "/conversations/s2/tools"),
            (HttpMethod::Post, "/e2ee/threads/t1/messages"),
            (HttpMethod::Get, "/e2ee/members/keys"),
            (HttpMethod::Post, "/tickets/llm"),
            (HttpMethod::Get, "/e2ee/threads/../t1/messages"),
        ] {
            assert_eq!(s.check(m, &p(r), b""), Err(CHILD_ROUTE_REFUSED), "{r}");
        }
        // Profil autre que `synco` : aucune lecture E2EE, même d'un salon des `refs`.
        let web = ChildScope { synco: false, ..scope() };
        assert_eq!(web.check(HttpMethod::Get, &p("/e2ee/threads/t1/messages"), b""), Err(CHILD_ROUTE_REFUSED));
        // Une seule partie par requête.
        let big = vec![b'a'; runtime_protocol::pipe::RELAY_CHUNK_BYTES + 1];
        assert_eq!(
            s.check(HttpMethod::Post, &p("/conversations/s1/tools/list_spaces/execute"), &big),
            Err(CHILD_BODY_TOO_LARGE)
        );
    }
}
