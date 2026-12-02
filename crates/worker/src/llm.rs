//! Client du **mandataire LLM** du superviseur (docs/plan/10 §4), pour L07.
//!
//! Le worker n'a pas de réseau IP : ses appels au fournisseur LLM passent en HTTP/1.1 **clair**
//! sur le socket Unix de son bac à sable. Le superviseur relaie vers l'URL de base du fournisseur
//! configuré pour **cette** conversation (en TLS), ajoute lui-même la clé API (D1 : la clé ne
//! quitte jamais le superviseur) et renvoie la réponse en flux (SSE compris).
//!
//! Règles du mandataire (vérifiées côté superviseur) :
//!
//! - chemin = suffixe de l'URL de base du fournisseur (`/chat/completions`, `/models`…),
//!   méthodes `GET` et `POST` seulement, sans `..`, `//`, `%`, `#` ;
//! - en-têtes relayés : `content-type`, `accept` ; `authorization` **seulement** pour la passerelle
//!   (ticket `sgt1` obtenu par `signed_request` vers `POST /api/runtime/v1/tickets/llm`), retiré et
//!   remplacé par la clé du runtime pour les autres fournisseurs ;
//! - corps ≤ 32 Mio ; 120 s sans octet, 10 min au total ; pas de redirection suivie.
//!
//! Erreurs du mandataire : statut `4xx`/`5xx` avec un corps `{"error":"<code>"}` (`proxy_*`).

use std::path::Path;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;

/// Hôte annoncé au mandataire (ignoré par lui).
pub const PROXY_HOST: &str = "llm-proxy";

/// Requête vers le fournisseur LLM de la conversation.
#[derive(Clone)]
pub struct LlmRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl core::fmt::Debug for LlmRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Ni en-têtes (ticket) ni corps (contenu de la conversation).
        f.debug_struct("LlmRequest").field("method", &self.method).field("path", &self.path).finish_non_exhaustive()
    }
}

impl LlmRequest {
    /// `method` (`GET`, `POST`) et `path` relatif à l'URL de base du fournisseur.
    #[must_use]
    pub fn new(method: &str, path: &str) -> Self {
        Self { method: method.to_owned(), path: path.to_owned(), headers: Vec::new(), body: Vec::new() }
    }

    /// Ajoute un en-tête.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Corps.
    #[must_use]
    pub fn body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
        self
    }
}

/// Échec d'un appel (code machine, sans contenu).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlmError {
    /// Socket du mandataire injoignable.
    Connect,
    /// Requête mal formée.
    InvalidRequest,
    /// Échange HTTP interrompu.
    Protocol,
}

impl core::fmt::Display for LlmError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Connect => "llm_proxy_unreachable",
            Self::InvalidRequest => "llm_invalid_request",
            Self::Protocol => "llm_protocol",
        })
    }
}

impl std::error::Error for LlmError {}

/// Réponse en flux.
pub struct LlmResponse {
    status: u16,
    headers: hyper::HeaderMap,
    body: hyper::body::Incoming,
    conn: tokio::task::JoinHandle<()>,
}

impl core::fmt::Debug for LlmResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LlmResponse").field("status", &self.status).finish_non_exhaustive()
    }
}

impl Drop for LlmResponse {
    fn drop(&mut self) {
        self.conn.abort();
    }
}

impl LlmResponse {
    /// Statut HTTP (celui du fournisseur, ou du mandataire pour ses refus `proxy_*`).
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// En-tête de réponse (`content-type`, `retry-after`).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Prochain morceau du corps (`None` à la fin).
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, LlmError> {
        loop {
            match self.body.frame().await {
                None => return Ok(None),
                Some(Err(_)) => return Err(LlmError::Protocol),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }
}

/// Refus **du mandataire** (corps `{"error":"proxy_*"}`) qui change la conduite du worker (15 §6.7, §6.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyRefusal {
    /// `403 proxy_model_forbidden` : modèle hors de l'ensemble autorisé (bug ou worker hostile). **Aucun repli** :
    /// `provider_error` pour le parent, `tool_failed` pour un enfant, et journal `model_forbidden`.
    ModelForbidden,
    /// `400 proxy_model_missing` : corps sans `model` utilisable (bug du worker) ; même conduite que ci-dessus.
    ModelMissing,
}

impl ProxyRefusal {
    /// Code du journal du worker (`model_forbidden`), sans contenu.
    #[must_use]
    pub const fn log_code(self) -> &'static str {
        "model_forbidden"
    }
}

/// Reconnaît un refus de modèle du mandataire d'après le statut et le corps de la réponse. Un `404` du
/// fournisseur (`model_not_found`) n'en est pas un : c'est le repli du §6.9 (même appel au palier `main`).
#[must_use]
pub fn proxy_refusal(status: u16, body: &[u8]) -> Option<ProxyRefusal> {
    let code = serde_json::from_slice::<serde_json::Value>(body).ok()?.get("error")?.as_str()?.to_owned();
    match (status, code.as_str()) {
        (403, "proxy_model_forbidden") => Some(ProxyRefusal::ModelForbidden),
        (400, "proxy_model_missing") => Some(ProxyRefusal::ModelMissing),
        _ => None,
    }
}

/// Envoie `req` au mandataire par le socket `socket` (une connexion par requête).
pub async fn send(socket: &Path, req: LlmRequest) -> Result<LlmResponse, LlmError> {
    let mut builder =
        hyper::Request::builder().method(req.method.as_str()).uri(req.path.as_str()).header("host", PROXY_HOST);
    for (k, v) in &req.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let request = builder.body(Full::new(Bytes::from(req.body))).map_err(|_| LlmError::InvalidRequest)?;
    let stream = tokio::net::UnixStream::connect(socket).await.map_err(|_| LlmError::Connect)?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.map_err(|_| LlmError::Protocol)?;
    let conn = tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = match sender.send_request(request).await {
        Ok(r) => r,
        Err(_) => {
            conn.abort();
            return Err(LlmError::Protocol);
        }
    };
    let status = resp.status().as_u16();
    let (parts, body) = resp.into_parts();
    Ok(LlmResponse { status, headers: parts.headers, body, conn })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refus_de_modele_reconnus_sans_repli_possible() {
        assert_eq!(proxy_refusal(403, br#"{"error":"proxy_model_forbidden"}"#), Some(ProxyRefusal::ModelForbidden));
        assert_eq!(proxy_refusal(400, br#"{"error":"proxy_model_missing"}"#), Some(ProxyRefusal::ModelMissing));
        assert_eq!(ProxyRefusal::ModelForbidden.log_code(), "model_forbidden");
    }

    #[test]
    fn autres_reponses_ne_sont_pas_des_refus_de_modele() {
        // Modèle inconnu du fournisseur : repli sur `main`, pas un refus du mandataire.
        assert_eq!(proxy_refusal(404, br#"{"error":{"code":"model_not_found"}}"#), None);
        assert_eq!(proxy_refusal(404, br#"{"error":"proxy_model_forbidden"}"#), None);
        assert_eq!(proxy_refusal(429, br#"{"error":"proxy_token_budget"}"#), None);
        assert_eq!(proxy_refusal(403, b"pas du json"), None);
        assert_eq!(proxy_refusal(403, br#"{"error":42}"#), None);
    }
}
