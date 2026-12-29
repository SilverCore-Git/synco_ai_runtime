//! Messages de salon écrits par l'agent en mode autonome (docs/plan/12 §4.3 et §10.7 ; L00i, L00j ;
//! PC88, PC94, PC97 à PC100). Rejoue octet pour octet `synco_app/src/assets/utils/agentMessage.ts`
//! (L15f) ; vecteurs : `docs/plan/vectors/message-v3.json`, `text-declaration.json`.
//!
//! | Fonction | Spec |
//! |---|---|
//! | [`agent_message_text`] | texte final engagé (mentions converties en jetons `<@:id>`) |
//! | [`text_salt`], [`text_commit`] | sel HKDF sous `CK` (inconnu de l'API) et empreinte salée |
//! | [`parse_td`], [`TextDeclaration`] | segment `td1:` et déclaration signée par l'utilisateur |
//! | [`target_digest`] | `SHA-256(JCS({ kind, target, argsRefs }))` = `serverDigests[n]` (12 §8.4 point 6) |
//! | [`encode_text_envelope`], [`parse_text_envelope`] | clair `{ salt, text }` d'un `m3` `rt1:` porteur de `td` |
//! | [`parse_m3_iv`], [`format_m3_iv`], [`thread_aad_v3`], [`thread_signed_v3`] | format `m3` (sept parties pour `rt1:`) |
//! | [`encrypt_thread_message_v3`], [`decrypt_thread_message`] | AES-256-GCM sous la clé du salon |
//!
//! La signature `csk` des octets [`thread_signed_v3`] n'est **pas** ici : `csk` reste au superviseur, qui
//! reconstruit lui-même les octets (jamais un oracle de signature pour le worker).

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::encoding::{b64, b64u, from_b64, from_b64u, from_hex, hex, is_valid_id};
use crate::error::{Error, Result};
use crate::plan::{jcs, parse_arg_ref};
use crate::primitives::{IV_LENGTH, TAG_LENGTH, hkdf32, open, seal, sha256};
use crate::rng::RandomSource;
use crate::secret::SymmetricKey;

/// Préfixe d'un `iv` `m3`.
pub const M3_PREFIX: &str = "m3.";
/// Préfixe d'un auteur runtime.
pub const RT1_AUTHOR_PREFIX: &str = "rt1:";
/// Préfixe de la septième partie.
pub const TD_PREFIX: &str = "td1:";
/// Mentions au plus par message de l'agent (borne de l'outil `send_message`, alignée sur l'app : 10).
pub const MAX_MENTIONS: usize = 10;
/// Longueur maximale d'un segment `td` (borne de l'API avant tout décodage) : quelques centaines
/// d'octets de déclaration et une signature ML-DSA-87 de 6 170 caractères (E2EE v5, D29).
pub const MAX_TD_LENGTH: usize = 8_192;
/// Longueurs de signature d'une déclaration : ECDSA P-256 P1363 (64), ML-DSA-87 (4 627, identité v5).
const TD_SIGNATURE_LENGTHS: [usize; 2] = [64, 4_627];

const HEX_LOWER: &[u8] = b"0123456789abcdef";

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => HEX_LOWER.contains(c),
        })
}

/// Auteur `rt1:<UUID>` (délégation en UUID minuscule).
#[must_use]
pub fn is_rt1_author(author: &str) -> bool {
    author.strip_prefix(RT1_AUTHOR_PREFIX).is_some_and(is_uuid)
}

fn is_b64(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    !s.is_empty()
        && s.len().saturating_sub(body.len()) <= 2
        && !body.is_empty()
        && body.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}

fn is_b64u_text(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| HEX_LOWER.contains(&c))
}

/// `rev` : entier décimal ≥ 0 sans zéro de tête, au plus 2⁵³ − 1 (16 chiffres au plus).
fn parse_rev(raw: &str) -> Option<u64> {
    let ok = !raw.is_empty()
        && raw.len() <= 16
        && raw.bytes().all(|c| c.is_ascii_digit())
        && (raw == "0" || !raw.starts_with('0'));
    ok.then(|| raw.parse::<u64>().ok()).flatten().filter(|r| *r <= crate::encoding::MAX_SAFE_INTEGER)
}

fn is_td_segment(td: &str) -> bool {
    td.strip_prefix(TD_PREFIX)
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(a, b)| is_b64u_text(a) && is_b64u_text(b))
}

// ---------------------------------------------------------------------------
// Format m3 (12 §4.3)
// ---------------------------------------------------------------------------

/// `iv` `m3` analysé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct M3Iv {
    /// IV AES-GCM (`b64`).
    pub iv: String,
    /// Identifiant de message tiré par l'écrivain.
    pub client_msg_id: String,
    /// `ai` ou `rt1:<delegationId>`.
    pub author: String,
    /// Signature (`b64`), vide = message `invalid` pour le lecteur.
    pub signature: String,
    /// Révision (0 = jamais modifié).
    pub rev: u64,
    /// Septième partie `td1:…` (auteur `rt1:` seulement).
    pub td: Option<String>,
}

/// `m3.` ivB64 `.` clientMsgId `.` author `.` signatureB64 `.` rev [`.` td] ; [`Error::InvalidInput`] sinon.
/// Une septième partie n'est admise qu'avec un auteur `rt1:` et le préfixe `td1:`.
pub fn parse_m3_iv(field: &str) -> Result<M3Iv> {
    let fail = Error::InvalidInput;
    let rest = field.strip_prefix(M3_PREFIX).ok_or(fail)?;
    let parts: Vec<&str> = rest.split('.').collect();
    let (iv, cmid, author, signature, rev, td) = match parts.as_slice() {
        [a, b, c, d, e] => (*a, *b, *c, *d, *e, None),
        [a, b, c, d, e, f] => (*a, *b, *c, *d, *e, Some(*f)),
        _ => return Err(fail),
    };
    let author_ok = author == "ai" || is_rt1_author(author);
    if !is_b64(iv) || !is_valid_id(cmid) || !author_ok || (!signature.is_empty() && !is_b64(signature)) {
        return Err(fail);
    }
    let rev = parse_rev(rev).ok_or(fail)?;
    if let Some(t) = td
        && (!is_rt1_author(author) || !is_td_segment(t))
    {
        return Err(fail);
    }
    Ok(M3Iv {
        iv: iv.to_owned(),
        client_msg_id: cmid.to_owned(),
        author: author.to_owned(),
        signature: signature.to_owned(),
        rev,
        td: td.map(str::to_owned),
    })
}

/// Écrit un `iv` `m3` ; refuse une forme que la lecture refuserait.
pub fn format_m3_iv(p: &M3Iv) -> Result<String> {
    let mut out = format!("{M3_PREFIX}{}.{}.{}.{}.{}", p.iv, p.client_msg_id, p.author, p.signature, p.rev);
    if let Some(td) = &p.td {
        out.push('.');
        out.push_str(td);
    }
    parse_m3_iv(&out)?;
    Ok(out)
}

/// AAD d'un `m3` : `synco-msg-v3|threadId|senderId|clientMsgId|author|rev:<rev>`.
#[must_use]
pub fn thread_aad_v3(thread_id: &str, sender_id: &str, client_msg_id: &str, author: &str, rev: u64) -> String {
    format!("synco-msg-v3|{thread_id}|{sender_id}|{client_msg_id}|{author}|rev:{rev}")
}

/// Domaine FIPS 204 de la signature ML-DSA-87 de la `csk` d'un runtime v2 sur un message `m3` d'auteur
/// `rt1:` (D44, octets de [`thread_signed_v3`] inchangés).
pub const RT_MESSAGE_DOMAIN: &str = "synco-e5-rt-message";

/// Octets signés d'un `m3` ; `td` (auteur `rt1:`) est couvert par la signature `csk` (PC97).
#[allow(clippy::too_many_arguments, reason = "octets du format, champ par champ comme la spec")]
#[must_use]
pub fn thread_signed_v3(
    thread_id: &str,
    sender_id: &str,
    client_msg_id: &str,
    author: &str,
    iv_b64: &str,
    ciphertext_b64: &str,
    rev: u64,
    td: Option<&str>,
) -> String {
    let mut s = format!(
        "synco-sig-v2|thread|{thread_id}|{sender_id}|{client_msg_id}|{author}|{iv_b64}|{ciphertext_b64}|rev:{rev}"
    );
    if let Some(td) = td {
        s.push('|');
        s.push_str(td);
    }
    s
}

/// Chiffré d'un message de salon (`content` et IV, `b64`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadCiphertext {
    /// IV (`b64`, 12 octets).
    pub iv_b64: String,
    /// Chiffré et tag (`b64`), champ `content`.
    pub ciphertext_b64: String,
}

/// Chiffre le clair d'un `m3` sous la clé du salon, AAD [`thread_aad_v3`].
pub fn encrypt_thread_message_v3(
    key: &SymmetricKey,
    aad: &str,
    plaintext: &str,
    rng: &mut impl RandomSource,
) -> Result<ThreadCiphertext> {
    let blob = seal(key.as_bytes(), aad.as_bytes(), plaintext.as_bytes(), rng)?;
    let (iv, ct) = blob.split_at_checked(IV_LENGTH).ok_or(Error::InvalidInput)?;
    Ok(ThreadCiphertext { iv_b64: b64(iv), ciphertext_b64: b64(ct) })
}

/// Déchiffre `content` avec l'IV et l'AAD donnés ; `None` au moindre écart (tag, UTF-8).
#[must_use]
pub fn decrypt_thread_message(key: &SymmetricKey, iv_b64: &str, aad: &[u8], ciphertext_b64: &str) -> Option<String> {
    let iv = from_b64(iv_b64).ok().filter(|i| i.len() == IV_LENGTH)?;
    let ct = from_b64(ciphertext_b64).ok().filter(|c| c.len() >= TAG_LENGTH)?;
    let mut blob = Zeroizing::new(Vec::with_capacity(iv.len().saturating_add(ct.len())));
    blob.extend_from_slice(&iv);
    blob.extend_from_slice(&ct);
    let plain = open(key.as_bytes(), aad, &blob)?;
    String::from_utf8(plain.to_vec()).ok()
}

// ---------------------------------------------------------------------------
// Texte final, sel, empreinte (12 §10.7)
// ---------------------------------------------------------------------------

/// Texte final d'un `message.send` / `message.edit` : `text`, suivi, pour chaque mention (dans l'ordre, sans
/// doublon) dont le jeton `<@:id>` n'est pas déjà dans le texte, d'une espace et du jeton. Aucune
/// normalisation. Identique à `agentMessageText` de l'app (L15f).
pub fn agent_message_text(text: &str, mention_user_ids: &[&str]) -> Result<String> {
    let mut out = text.to_owned();
    let mut seen: Vec<&str> = Vec::new();
    for id in mention_user_ids {
        if !is_valid_id(id) {
            return Err(Error::InvalidInput);
        }
        if seen.contains(id) {
            continue;
        }
        seen.push(id);
        let token = format!("<@:{id}>");
        if !text.contains(&token) {
            out.push(' ');
            out.push_str(&token);
        }
    }
    Ok(out)
}

/// Plages de points de code refusées dans un texte écrit par l'agent (PC111) : **mêmes** plages que
/// `hiddenChars.ts` de l'app (`hasHiddenChars`), vérifiées point de code par point de code contre le code
/// réel de l'app (`docs/plan/vectors/hidden-chars.json`).
const HIDDEN_RANGES: [(u32, u32); 19] = [
    (0x0000, 0x0008),
    (0x000b, 0x001f),
    (0x007f, 0x009f),
    (0x00ad, 0x00ad),
    (0x034f, 0x034f),
    (0x061c, 0x061c),
    (0x115f, 0x1160),
    (0x17b4, 0x17b5),
    (0x180b, 0x180f),
    (0x200b, 0x200f),
    (0x2028, 0x202e),
    (0x2060, 0x206f),
    (0x3164, 0x3164),
    (0xfe00, 0xfe0d),
    (0xfeff, 0xfeff),
    (0xffa0, 0xffa0),
    (0xfff9, 0xfffb),
    (0xe0000, 0xe007f),
    (0xe0100, 0xe01ef),
];

/// Vrai si `c` est un caractère de contrôle (hors `\n` et `\t`), invisible, bidirectionnel ou « tag » :
/// refusé dans un texte écrit par l'agent (PC111), sans nettoyage.
#[must_use]
pub fn is_hidden_char(c: char) -> bool {
    let cp = u32::from(c);
    HIDDEN_RANGES.iter().any(|&(lo, hi)| (lo..=hi).contains(&cp))
}

/// Vrai si le texte contient un caractère refusé ([`is_hidden_char`]) : le worker abandonne alors
/// l'action avant toute demande de signature (`hasHiddenChars` de l'app, mêmes plages).
#[must_use]
pub fn has_hidden_chars(text: &str) -> bool {
    text.chars().any(is_hidden_char)
}

/// Identifiants des jetons de mention `<@:id>` du texte, dans l'ordre, sans doublon : exactement les
/// références `user` qu'extrait l'app (`REFERENCE_TOKEN_REGEX` de `useReferences.ts`, `id` en
/// `[A-Za-z0-9_-]+`, recherche de gauche à droite sans chevauchement). Aucune borne ici : l'appelant
/// refuse au-delà de [`MAX_MENTIONS`].
#[must_use]
pub fn mention_ids(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(off) = text.get(i..).and_then(|r| r.find("<@:")) {
        let start = i.saturating_add(off).saturating_add(3);
        let len = bytes
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_' || **b == b'-')
            .count();
        let end = start.saturating_add(len);
        if len > 0 && bytes.get(end) == Some(&b'>') {
            // Octets ASCII seulement : la tranche est sur des frontières de caractères.
            let id = text.get(start..end).unwrap_or_default();
            if !out.iter().any(|x| x == id) {
                out.push(id.to_owned());
            }
            i = end.saturating_add(1);
        } else {
            // Comme une expression rationnelle : reprise au caractère suivant le `<`.
            i = i.saturating_add(off).saturating_add(1);
        }
    }
    out
}

/// `info` du sel : `synco-text-salt-v1|sessionId|planId|n`.
#[must_use]
pub fn text_salt_info(session_id: &str, plan_id: &str, n: u64) -> String {
    format!("synco-text-salt-v1|{session_id}|{plan_id}|{n}")
}

/// `HKDF-SHA256(ikm = CK, salt = vide, info, L = 32)` (PC98) : inconnu de l'API.
pub fn text_salt(ck: &SymmetricKey, session_id: &str, plan_id: &str, n: u64) -> Result<Zeroizing<[u8; 32]>> {
    if !is_valid_id(session_id) || !is_valid_id(plan_id) || n < 1 {
        return Err(Error::InvalidInput);
    }
    hkdf32(ck.as_bytes(), &[], text_salt_info(session_id, plan_id, n).as_bytes())
}

/// `hex(SHA-256(utf8("synco-text-commit-v1|") ‖ sel ‖ utf8(texte)))`.
#[must_use]
pub fn text_commit(salt: &[u8; 32], text: &str) -> String {
    let mut bytes = Zeroizing::new(Vec::with_capacity(21usize.saturating_add(32).saturating_add(text.len())));
    bytes.extend_from_slice(b"synco-text-commit-v1|");
    bytes.extend_from_slice(salt);
    bytes.extend_from_slice(text.as_bytes());
    hex(&sha256(&bytes))
}

// ---------------------------------------------------------------------------
// Déclaration (12 §10.7)
// ---------------------------------------------------------------------------

/// `kind` d'une déclaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclarationKind {
    /// `message.send`.
    Send,
    /// `message.edit`.
    Edit,
}

impl DeclarationKind {
    /// Valeur JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Send => "message.send",
            Self::Edit => "message.edit",
        }
    }

    /// Lecture stricte.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "message.send" => Some(Self::Send),
            "message.edit" => Some(Self::Edit),
            _ => None,
        }
    }

    /// Champs de cible permis (un champ venu par `argsRefs` est absent de `target`).
    #[must_use]
    pub const fn target_fields(self) -> &'static [&'static str] {
        match self {
            Self::Send => &["threadId", "replyTo"],
            Self::Edit => &["messageId"],
        }
    }
}

/// Déclaration du texte signée par l'utilisateur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextDeclaration {
    /// Org du plan.
    pub org_id: String,
    /// Propriétaire (signataire).
    pub user_id: String,
    /// Plan.
    pub plan_id: String,
    /// Action.
    pub n: u64,
    /// `message.send` ou `message.edit`.
    pub kind: DeclarationKind,
    /// Cible (identifiants).
    pub target: Map<String, Value>,
    /// Champs de cible venus d'une autre action.
    pub args_refs: Option<Map<String, Value>>,
    /// Empreinte salée du texte final.
    pub text_commit: String,
}

/// Segment `td1:` lu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTd {
    /// Déclaration.
    pub declaration: TextDeclaration,
    /// `utf8(JCS(déclaration))`, tel que signé.
    pub canonical: String,
    /// Signature : ECDSA P1363 (64 octets) ou ML-DSA-87 (4 627 octets).
    pub signature: Vec<u8>,
}

const DECL_KEYS: [&str; 9] = ["v", "orgId", "userId", "planId", "n", "kind", "target", "argsRefs", "textCommit"];

fn id_map(value: &Value, allowed: &[&str], ok: impl Fn(&str) -> bool) -> Option<Map<String, Value>> {
    let m = value.as_object()?;
    m.iter().all(|(k, v)| allowed.contains(&k.as_str()) && v.as_str().is_some_and(&ok)).then(|| m.clone())
}

/// Forme stricte d'une déclaration lue (types, champs, `kind`).
#[must_use]
pub fn read_declaration(value: &Value) -> Option<TextDeclaration> {
    let o = value.as_object()?;
    if o.keys().any(|k| !DECL_KEYS.contains(&k.as_str())) {
        return None;
    }
    let s = |k: &str| o.get(k).and_then(Value::as_str);
    let id = |k: &str| s(k).filter(|v| is_valid_id(v)).map(str::to_owned);
    if o.get("v").and_then(Value::as_u64) != Some(1) || o.get("v").is_some_and(|v| !v.is_u64()) {
        return None;
    }
    let n = o.get("n").and_then(Value::as_u64).filter(|n| (1..=100).contains(n))?;
    let kind = s("kind").and_then(DeclarationKind::parse)?;
    let text_commit = s("textCommit").filter(|c| is_hex64(c))?.to_owned();
    let fields = kind.target_fields();
    let target = id_map(o.get("target")?, fields, is_valid_id)?;
    let args_refs = match o.get("argsRefs") {
        None => None,
        Some(r) => {
            let m = id_map(r, fields, |v| parse_arg_ref(v).is_some())?;
            if m.keys().any(|k| target.contains_key(k)) {
                return None;
            }
            Some(m)
        }
    };
    Some(TextDeclaration {
        org_id: id("orgId")?,
        user_id: id("userId")?,
        plan_id: id("planId")?,
        n,
        kind,
        target,
        args_refs,
        text_commit,
    })
}

/// Objet JSON de la déclaration (`argsRefs` omis s'il est absent).
#[must_use]
pub fn declaration_value(d: &TextDeclaration) -> Value {
    let mut o = Map::new();
    o.insert("v".into(), Value::from(1u64));
    o.insert("orgId".into(), Value::String(d.org_id.clone()));
    o.insert("userId".into(), Value::String(d.user_id.clone()));
    o.insert("planId".into(), Value::String(d.plan_id.clone()));
    o.insert("n".into(), Value::from(d.n));
    o.insert("kind".into(), Value::String(d.kind.as_str().to_owned()));
    o.insert("target".into(), Value::Object(d.target.clone()));
    if let Some(r) = &d.args_refs {
        o.insert("argsRefs".into(), Value::Object(r.clone()));
    }
    o.insert("textCommit".into(), Value::String(d.text_commit.clone()));
    Value::Object(o)
}

/// Octets signés par l'utilisateur : `synco-text-decl-v1|` ‖ JCS(déclaration).
pub fn declaration_signed_bytes(d: &TextDeclaration) -> Result<String> {
    Ok(format!("synco-text-decl-v1|{}", jcs(&declaration_value(d))?))
}

/// Lit un segment `td1:` : `b64u` stricts, JSON dont la sérialisation JCS redonne les mêmes octets, forme
/// de la déclaration, signature de 64 ou 4 627 octets ; `None` sinon.
#[must_use]
pub fn parse_td(td: &str) -> Option<ParsedTd> {
    if td.len() > MAX_TD_LENGTH || !is_td_segment(td) {
        return None;
    }
    let (body, sig) = td.strip_prefix(TD_PREFIX)?.split_once(':')?;
    let bytes = from_b64u(body).ok()?;
    let signature = from_b64u(sig).ok().filter(|s| TD_SIGNATURE_LENGTHS.contains(&s.len()))?;
    // `b64u` canonique (aucun bit de fin parasite) : la réécriture redonne le même texte.
    if b64u(&bytes) != body || b64u(&signature) != sig {
        return None;
    }
    let canonical = String::from_utf8(bytes).ok()?;
    let value: Value = serde_json::from_str(&canonical).ok()?;
    if jcs(&value).ok()? != canonical {
        return None;
    }
    let declaration = read_declaration(&value)?;
    Some(ParsedTd { declaration, canonical, signature })
}

/// Segment `td1:` d'une déclaration et de sa signature (P1363) ; sert aux tests et aux vecteurs : seule
/// l'app signe une déclaration, avec la clé d'identité de l'utilisateur.
pub fn format_td(d: &TextDeclaration, signature: &[u8]) -> Result<String> {
    if !TD_SIGNATURE_LENGTHS.contains(&signature.len()) {
        return Err(Error::InvalidInput);
    }
    Ok(format!("{TD_PREFIX}{}:{}", b64u(jcs(&declaration_value(d))?.as_bytes()), b64u(signature)))
}

/// Préimage du condensat de cible : `{ kind, target, argsRefs? }`.
#[must_use]
pub fn target_digest_input(kind: &str, target: &Map<String, Value>, args_refs: Option<&Map<String, Value>>) -> Value {
    let mut o = Map::new();
    o.insert("kind".into(), Value::String(kind.to_owned()));
    o.insert("target".into(), Value::Object(target.clone()));
    if let Some(r) = args_refs {
        o.insert("argsRefs".into(), Value::Object(r.clone()));
    }
    Value::Object(o)
}

/// `JCS({ kind, target, argsRefs? })`, préimage canonique du condensat de cible.
#[must_use]
pub fn jcs_target(kind: &str, target: &Map<String, Value>, args_refs: Option<&Map<String, Value>>) -> String {
    jcs(&target_digest_input(kind, target, args_refs)).unwrap_or_default()
}

/// `hex(SHA-256(JCS({ kind, target, argsRefs })))` = `serverDigests[n]` d'une action ciblée (12 §8.4 point 6).
pub fn target_digest(
    kind: &str,
    target: &Map<String, Value>,
    args_refs: Option<&Map<String, Value>>,
) -> Result<String> {
    Ok(hex(&sha256(jcs(&target_digest_input(kind, target, args_refs))?.as_bytes())))
}

// ---------------------------------------------------------------------------
// Enveloppe du clair (12 §10.7)
// ---------------------------------------------------------------------------

/// Clair d'un `m3` `rt1:` porteur de `td` : `utf8(JCS({ salt, text }))`, sel en hexadécimal minuscule.
pub fn encode_text_envelope(salt_hex: &str, text: &str) -> Result<String> {
    if !is_hex64(salt_hex) {
        return Err(Error::InvalidInput);
    }
    let mut o = Map::new();
    o.insert("salt".into(), Value::String(salt_hex.to_owned()));
    o.insert("text".into(), Value::String(text.to_owned()));
    jcs(&Value::Object(o))
}

/// Enveloppe stricte et canonique (exactement `salt` et `text`) ; `(sel, texte)` ou `None`.
#[must_use]
pub fn parse_text_envelope(plaintext: &str) -> Option<([u8; 32], String)> {
    let v: Value = serde_json::from_str(plaintext).ok()?;
    let o = v.as_object()?;
    let salt = o.get("salt")?.as_str().filter(|s| is_hex64(s))?;
    let text = o.get("text")?.as_str()?;
    if o.len() != 2 || jcs(&v).ok()? != plaintext {
        return None;
    }
    let bytes: [u8; 32] = from_hex(salt).ok()?.try_into().ok()?;
    Some((bytes, text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texte_final_et_mentions() {
        assert_eq!(agent_message_text("Salut", &[]).unwrap(), "Salut");
        assert_eq!(agent_message_text("Salut", &["u1", "u2", "u1"]).unwrap(), "Salut <@:u1> <@:u2>");
        assert_eq!(agent_message_text("Salut <@:u1>", &["u1"]).unwrap(), "Salut <@:u1>");
        assert!(agent_message_text("x", &["a b"]).is_err());
    }

    #[test]
    fn jetons_de_mention_comme_l_app() {
        assert_eq!(mention_ids("Salut <@:u1> et <@:u-2_x> <@:u1>"), ["u1", "u-2_x"]);
        // Jeton invalide ignoré, recherche reprise juste après le `<`.
        assert_eq!(mention_ids("<@:a b> <@:<@:u3> <@:> <@:é> <#:t1> <@:u4"), ["u3"]);
        assert!(mention_ids("aucune mention").is_empty());
    }

    #[test]
    fn rev_et_auteur() {
        assert_eq!(parse_rev("0"), Some(0));
        assert_eq!(parse_rev("01"), None);
        assert_eq!(parse_rev("-1"), None);
        assert!(is_rt1_author("rt1:a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"));
        assert!(!is_rt1_author("rt1:A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D"));
        assert!(!is_rt1_author("rt1:abc"));
    }
}
