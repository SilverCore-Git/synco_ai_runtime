//! Domaine `files` dans le worker (L15-cdn ; docs/plan/10 §4.3, 04 §4.3 ; catalogue L14 §5.2).
//!
//! `read_file` (lecture W, étape 2 du relais CDN) :
//!
//! 1. `POST /e2ee/files/:fileId/download` (canal signé) : l'API contrôle org, accès actuel, entrée de clé
//!    d'espace et taille, et rend un ticket CDN `down` de 60 s, le chemin de l'objet et les champs de
//!    chiffrement ; un fichier hors périmètre ou hors délégation est refusé **là** ;
//! 2. `GET /object` sur le relais `cdn` du superviseur (`/run/synco/cdn.sock`), qui est seul à joindre le CDN
//!    de sa configuration ;
//! 3. déchiffrement **ici** : clé du fichier déballée sous la clé d'espace de la version `keyVersion`
//!    (manifeste authentifié : nom et taille, FC11), morceaux GCM ; le clair n'existe que dans le worker ;
//! 4. UTF-8 coupé à `maxBytes` sans couper un caractère (comme `readTextFile` de l'app), résultat
//!    `{ id, name, spaceId, version, content, truncated }`, enveloppé `<untrusted source="file:<id>">` par
//!    l'agent (texte de tiers).
//!
//! Fichier à l'ancien format (clé emballée sans `v3:`) : aucun manifeste, donc ni nom, ni taille, ni identifiant
//! du fichier ne sont liés au contenu (seule l'authenticité des morceaux l'est) ; le résultat porte alors
//! `"legacyFormat": true`.
//!
//! Aucun contenu, nom de fichier ni ticket n'est journalisé. `create_file` et `create_folder` restent à
//! l'appareil : le relais ne sait que **lire** (10 §4.3 : une seule requête admise, `GET /object`).

use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty, Limited};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use synco_e2ee::file::{decrypt_file, open_file_key, parse_file_iv};
use synco_e2ee::plan::TEXT_FILE_EXTENSIONS;

use super::{Outcome, ToolCtx, error};
use crate::api::PREFIX;
use runtime_protocol::pipe::HttpMethod;

/// `read_file`.
pub const READ_FILE: &str = "read_file";

/// Noms des outils `client` de ce domaine que le worker sait exécuter.
pub const HANDLED: [&str; 1] = [READ_FILE];

/// Nom du socket du relais, à côté de `llm.sock` (même répertoire, monté sous `/run/synco/`).
pub const CDN_SOCKET_NAME: &str = "cdn.sock";

/// Texte rendu au plus (`MAX_TEXT_BYTES` de l'app, 09 §4).
pub const MAX_TEXT_BYTES: usize = 262_144;
const MAX_TEXT_U64: u64 = 262_144;
/// Objet chiffré lu au plus (256 Kio + 4 Kio, 10 §4.3).
pub const MAX_OBJECT_BYTES: usize = 256 * 1024 + 4 * 1024;
const MAX_OBJECT_U64: u64 = 256 * 1024 + 4 * 1024;
/// Délai d'une lecture au relais (au-delà de ses propres délais de 10 s et 20 s).
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Corps d'erreur du relais lu au plus.
const ERROR_BODY_MAX: usize = 4 * 1024;
/// Plus long ticket relayé.
const TICKET_MAX: usize = 2048;

/// Exécution par le chemin générique des domaines : jamais utilisée par l'agent (qui passe par le socket du
/// relais de [`ToolCtx::cdn_socket`]). Sans socket : refus explicite.
pub async fn run(ctx: &ToolCtx<'_>, name: &str, args: &Value) -> Option<Outcome> {
    match name {
        READ_FILE => Some(read_file(ctx, args).await),
        _ => None,
    }
}

/// `isTextFile` de l'app : extension reconnue (`TEXT_FILE_FORMATS`) ou type `text/*`.
#[must_use]
pub fn is_text_file(name: &str, mime: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_lowercase());
    ext.is_some_and(|e| TEXT_FILE_EXTENSIONS.contains(&e.as_str())) || mime.starts_with("text/")
}

/// Coupe des octets UTF-8 à `max` sans laisser de caractère coupé en deux (`decodeUtf8Clipped` de l'app) ;
/// un BOM initial est retiré, comme `TextDecoder`.
#[must_use]
pub fn decode_clipped(bytes: &[u8], max: usize) -> (String, bool) {
    let (slice, truncated) = if bytes.len() <= max {
        (bytes, false)
    } else {
        let mut end = max;
        while end > 0 && bytes.get(end).is_some_and(|b| b & 0xc0 == 0x80) {
            end = end.saturating_sub(1);
        }
        (bytes.get(..end).unwrap_or_default(), true)
    };
    let text = String::from_utf8_lossy(slice);
    (text.strip_prefix('\u{feff}').unwrap_or(&text).to_owned(), truncated)
}

fn api_error(r: &crate::api::ApiResponse) -> Outcome {
    match r.code() {
        Some("lease_conflict") => Outcome::LeaseLost,
        Some(c) => error(c),
        None => error("tool_failed"),
    }
}

fn text_field<'a>(v: &'a Value, key: &str, max: usize) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= max)
}

/// Réponse du relais.
struct Relayed {
    status: u16,
    body: Bytes,
}

/// `GET /object` sur le relais : chemin d'objet et ticket de l'API. `Err(code)` : socket injoignable, délai.
async fn relay_get(socket: &Path, object: &str, ticket: &str) -> Result<Relayed, &'static str> {
    let request = hyper::Request::builder()
        .method("GET")
        .uri("/object")
        .header("host", "cdn-relay")
        .header("x-synco-object", object)
        .header("x-synco-cdn-ticket", ticket)
        .body(Empty::<Bytes>::new())
        .map_err(|_| "cdn_refused")?;
    let exchange = async {
        let stream = tokio::net::UnixStream::connect(socket).await.map_err(|_| "cdn_refused")?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.map_err(|_| "cdn_refused")?;
        let conn = tokio::spawn(async move {
            let _ = conn.await;
        });
        let result = async {
            let resp = sender.send_request(request).await.map_err(|_| "cdn_refused")?;
            let status = resp.status().as_u16();
            let max = if status == 200 { MAX_OBJECT_BYTES } else { ERROR_BODY_MAX };
            let body = Limited::new(resp.into_body(), max).collect().await.map_err(|_| "cdn_too_large")?.to_bytes();
            Ok(Relayed { status, body })
        }
        .await;
        conn.abort();
        result
    };
    tokio::time::timeout(CALL_TIMEOUT, exchange).await.map_err(|_| "cdn_timeout")?
}

/// Erreur du relais (`{"error":"cdn_…","status"?}`), sinon `cdn_status`.
fn relay_error(r: &Relayed) -> Outcome {
    let body: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
    let code = body
        .get("error")
        .and_then(Value::as_str)
        .filter(|c| matches!(*c, "cdn_refused" | "cdn_too_large" | "cdn_timeout" | "cdn_status"));
    let mut out = json!({ "error": code.unwrap_or("cdn_status") });
    if let Some(s) = body.get("status").and_then(Value::as_u64) {
        crate::json_set(&mut out, "status", json!(s));
    }
    Outcome::Failed(out)
}

async fn read_file(ctx: &ToolCtx<'_>, args: &Value) -> Outcome {
    let Some(socket) = ctx.cdn_socket else { return super::unavailable(READ_FILE) };
    let Some(id) = args.get("fileId").and_then(Value::as_str).filter(|i| runtime_protocol::ids::is_identifier(i))
    else {
        return error("invalid_arguments");
    };
    let max = match args.get("maxBytes") {
        None | Some(Value::Null) => MAX_TEXT_BYTES,
        Some(v) => match v.as_u64().filter(|n| (1..=MAX_TEXT_U64).contains(n)) {
            Some(n) => usize::try_from(n).unwrap_or(MAX_TEXT_BYTES),
            None => return error("invalid_arguments"),
        },
    };
    // 1. Ticket, chemin de l'objet et champs de chiffrement : l'API contrôle périmètre, accès, clé et taille.
    let body = json!({ "leaseEpoch": ctx.lease_epoch });
    let path = format!("{PREFIX}/e2ee/files/{id}/download");
    let Ok(r) = ctx.api.call(HttpMethod::Post, &path, Some(&body)).await else { return error("tool_failed") };
    if !r.ok() {
        return api_error(&r);
    }
    let b = &r.body;
    let fields = (|| {
        Some((
            text_field(b, "ticket", TICKET_MAX)?,
            text_field(b, "objectPath", 128)?,
            b.get("size").and_then(Value::as_u64)?,
            text_field(b, "encryptedFileKey", 8192)?,
            u32::try_from(b.get("keyVersion").and_then(Value::as_u64)?).ok()?,
            text_field(b, "iv", 256)?,
            text_field(b, "mimeType", 255).unwrap_or("application/octet-stream"),
            text_field(b, "version", 100)?,
            text_field(b, "workspaceId", 64).filter(|w| runtime_protocol::ids::is_identifier(w))?,
            text_field(b, "originalName", 255)?,
        ))
    })();
    let Some((ticket, object, size, efk, key_version, iv, mime, version, space, name)) = fields else {
        return error("tool_failed");
    };
    // Rien n'est téléchargé pour un fichier qui n'est pas du texte (comme `readTextFile`).
    if !is_text_file(name, mime) {
        return error("not_text");
    }
    if size > MAX_OBJECT_U64 {
        return error("file_too_large");
    }
    // 2. Clé d'espace de la version qui emballe la clé du fichier : absente → attente de clé (03 §11).
    let Some(kek) = ctx.api.link().with_keys(|k| k.space_version(space, key_version)) else {
        return Outcome::NeedKey { kind: "space", reference: space.to_owned(), min_version: None };
    };
    // Formats lus AVANT l'appel : un fichier illisible ne coûte aucune lecture au CDN.
    let Ok(format) = parse_file_iv(iv) else { return error("file_unreadable") };
    let opened = match open_file_key(efk, &kek, name) {
        Ok(o) => o,
        // Le manifeste authentifié ne porte pas le nom de l'enregistrement : contenu peut-être substitué (FC11).
        Err(synco_e2ee::Error::FileSubstituted) => return error("file_substituted"),
        Err(_) => return error("file_unreadable"),
    };
    // 3. Lecture par le relais du superviseur (seule voie vers le CDN).
    let relayed = match relay_get(socket, object, ticket).await {
        Ok(r) => r,
        Err(code) => return error(code),
    };
    if relayed.status != 200 {
        return relay_error(&relayed);
    }
    if u64::try_from(relayed.body.len()).ok() != Some(size) {
        return error("cdn_status");
    }
    // 4. Déchiffrement : tout ou rien (chaque morceau authentifié, taille et nom du manifeste).
    let plain = match decrypt_file(&opened, &format, &relayed.body) {
        Ok(p) => p,
        Err(synco_e2ee::Error::FileSubstituted) => return error("file_substituted"),
        Err(_) => return error("file_unreadable"),
    };
    let (content, truncated) = decode_clipped(&plain, max);
    let mut result = json!({
        "id": id,
        "name": name,
        "spaceId": space,
        "version": version,
        "content": content,
        "truncated": truncated,
    });
    // Fichier à l'ancien format (sans `v3:`) : ni nom, ni taille, ni identifiant liés à un manifeste authentifié ;
    // seule l'authenticité des morceaux est prouvée. Le modèle (et l'utilisateur) en sont avertis (12 §4.2).
    if opened.manifest().is_none() {
        crate::json_set(&mut result, "legacyFormat", json!(true));
    }
    Outcome::Done(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fichier_texte_comme_l_app() {
        assert!(is_text_file("notes.md", "application/octet-stream"));
        assert!(is_text_file("NOTES.MD", ""));
        assert!(is_text_file("script", "text/plain"));
        assert!(is_text_file("data.json", "application/json"));
        assert!(!is_text_file("photo.png", "image/png"));
        assert!(!is_text_file("archive", "application/zip"));
        assert!(!is_text_file("md", "application/octet-stream"), "sans point : pas d'extension");
        assert!(!is_text_file(
            "fichier.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        ));
    }

    #[test]
    fn coupe_utf8_sans_couper_un_caractere() {
        assert_eq!(decode_clipped("héllo".as_bytes(), 100), ("héllo".to_owned(), false));
        // `é` = 2 octets : couper à 2 retombe avant le caractère.
        assert_eq!(decode_clipped("héllo".as_bytes(), 2), ("h".to_owned(), true));
        assert_eq!(decode_clipped("héllo".as_bytes(), 3), ("hé".to_owned(), true));
        assert_eq!(decode_clipped("日本語".as_bytes(), 4), ("日".to_owned(), true));
        assert_eq!(decode_clipped("日本語".as_bytes(), 9), ("日本語".to_owned(), false));
        assert_eq!(decode_clipped(b"abc", 0), (String::new(), true));
        // BOM retiré ; octets invalides remplacés (TextDecoder).
        assert_eq!(decode_clipped(b"\xef\xbb\xbfabc", 100), ("abc".to_owned(), false));
        assert_eq!(decode_clipped(b"a\xffb", 100), ("a\u{fffd}b".to_owned(), false));
    }
}
