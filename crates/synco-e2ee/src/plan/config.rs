//! Types d'action de configuration (12 §4.2 bis, 15 §13, PC147 à PC150) : arguments stricts, refus de
//! tout champ ou valeur de clé, détection des secrets. Mêmes règles que l'app
//! (`planKinds/orgConfigArgs.ts`, `secretPasteGuard.ts`) ; vecteurs `org-config-kinds.json` et
//! `secret-paste-cases.json`.
//!
//! Ces `kind` sont **toujours** exécutés par l'appareil (mode plan et mode autonome, PC149) : aucun ne
//! passe par [`super::conditional_executor`] côté agent, et le worker n'a aucune route pour les écrire.

use serde_json::{Map, Value};

use super::ActionKind;
use crate::encoding::MAX_SAFE_INTEGER;

/// Outil du manifeste auquel sont liés les `kind` de configuration : l'org peut le passer en `deny` pour
/// fermer toute configuration par la conversation (même règle que les kinds de L00i).
pub const CONFIG_TOOL: &str = "change_org_settings";

/// Modules de l'org (`activeModules`).
pub const MODULES: [&str; 4] = ["todo", "files", "ai", "agenda"];
/// Politiques d'org IA actives (12 §11.1, `featurePolicyContract.ts`).
pub const POLICY_FEATURES: [&str; 7] = [
    "autonomous_mode",
    "runtime_mode",
    "tool_auto_accept",
    "web_access",
    "subagents",
    "agent_memory",
    "personal_ai_providers",
];
/// Fonctionnalités à activation personnelle (12 §11.3).
pub const OPT_IN_FEATURES: [&str; 2] = ["autonomous_mode", "web_access"];
/// Plafonds de `aiConfig.runtime.limits` (`runtimePolicyContract.ts`).
pub const LIMIT_KEYS: [&str; 7] = [
    "maxStepsPerTurn",
    "maxTokensPerConversation",
    "maxTokensPerTurn",
    "maxTurnDurationSecs",
    "maxOutputTokensPerCall",
    "confirmationTimeoutSecs",
    "keyTimeoutSecs",
];
/// Noms de champ refusés à toute profondeur (comparés en minuscules, sans `_` ni `-`).
pub const SECRET_FIELD_NAMES: [&str; 6] = ["apikey", "key", "secret", "token", "password", "apisecret"];

/// Préfixes de clés connus (un jeton qui commence ainsi et compte au moins 20 caractères est un secret).
pub const SECRET_PREFIXES: [&str; 12] =
    ["sk-", "AIza", "xai-", "gsk_", "hf_", "ghp_", "gho_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "AKIA"];
/// Longueur minimale d'un jeton à préfixe connu.
pub const PREFIXED_MIN_LEN: usize = 20;
/// Longueur minimale d'un jeton sans préfixe connu, testé à l'entropie.
pub const ENTROPY_MIN_LEN: usize = 32;
/// Entropie de Shannon minimale (bits par caractère) d'un jeton sans préfixe.
pub const ENTROPY_MIN_BITS: f64 = 4.0;
/// Longueur minimale d'un jeton fait de chiffres hexadécimaux minuscules (règle dédiée).
pub const HEX_MIN_LEN: usize = 32;
/// Hôtes dont les adresses sont retirées avant l'analyse (identifiants de documents, pas des clés).
pub const IGNORED_URL_HOSTS: [&str; 2] = ["docs.google.com", "drive.google.com"];

const fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Entropie de Shannon d'un jeton ASCII, en bits par caractère.
fn entropy_bits(token: &str) -> f64 {
    let mut counts = [0u32; 128];
    let mut len = 0u32;
    for b in token.bytes() {
        if let Some(c) = counts.get_mut(usize::from(b)) {
            *c = c.saturating_add(1);
            len = len.saturating_add(1);
        }
    }
    if len == 0 {
        return 0.0;
    }
    let total = f64::from(len);
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / total;
            -p * p.log2()
        })
        .sum()
}

/// Un jeton (suite maximale de `[A-Za-z0-9_-]`) ressemble-t-il à une clé d'API ?
#[must_use]
pub fn token_is_secret(token: &str) -> bool {
    let len = token.chars().count();
    if SECRET_PREFIXES.iter().any(|p| token.starts_with(p)) && len >= PREFIXED_MIN_LEN {
        return true;
    }
    if len >= HEX_MIN_LEN && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return true;
    }
    if len < ENTROPY_MIN_LEN {
        return false;
    }
    let upper = token.chars().any(|c| c.is_ascii_uppercase());
    let lower = token.chars().any(|c| c.is_ascii_lowercase());
    let digit = token.chars().any(|c| c.is_ascii_digit());
    upper && lower && digit && entropy_bits(token) >= ENTROPY_MIN_BITS
}

/// Le texte contient-il un jeton qui ressemble à une clé d'API (15 §13.4) ?
#[must_use]
pub fn looks_like_secret(text: &str) -> bool {
    without_ignored_urls(text).split(|c: char| !is_token_char(c)).any(token_is_secret)
}

/// Le texte sans les adresses `http(s)://` des hôtes de [`IGNORED_URL_HOSTS`] (jusqu'au prochain blanc).
fn without_ignored_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("http") {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        let after_scheme = from.strip_prefix("https://").or_else(|| from.strip_prefix("http://"));
        let Some(tail) = after_scheme else {
            out.push_str("http");
            rest = from.get(4..).unwrap_or_default();
            continue;
        };
        let host_end = tail.find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace()).unwrap_or(tail.len());
        let host = tail.get(..host_end).unwrap_or_default();
        if IGNORED_URL_HOSTS.contains(&host) {
            let url_end = tail.find(char::is_whitespace).unwrap_or(tail.len());
            rest = tail.get(url_end..).unwrap_or_default();
        } else {
            let scheme_len = from.len().saturating_sub(tail.len());
            out.push_str(from.get(..scheme_len).unwrap_or_default());
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

fn normalized_field(name: &str) -> String {
    name.chars().filter(|c| *c != '_' && *c != '-').flat_map(char::to_lowercase).collect()
}

/// Un nom de champ ou une valeur, à toute profondeur, porte-t-il une clé (PC148) ?
#[must_use]
pub fn carries_secret(value: &Value) -> bool {
    match value {
        Value::String(s) => looks_like_secret(s),
        Value::Array(items) => items.iter().any(carries_secret),
        Value::Object(map) => map.iter().any(|(k, v)| {
            SECRET_FIELD_NAMES.contains(&normalized_field(k).as_str()) || looks_like_secret(k) || carries_secret(v)
        }),
        _ => false,
    }
}

fn is_slug(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && s.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn is_text(s: &str, max: usize) -> bool {
    let len = s.chars().count();
    (1..=max).contains(&len) && !s.chars().any(char::is_control)
}

fn is_tool_name(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Adresse : `https://` (ou `http://` si `http_ok`), sans espace ni caractère de contrôle, ≤ `max`.
fn is_url(s: &str, max: usize, http_ok: bool) -> bool {
    let scheme = s.starts_with("https://") || (http_ok && s.starts_with("http://"));
    scheme && is_text(s, max) && !s.chars().any(char::is_whitespace)
}

fn is_model(v: &Value) -> bool {
    v.as_str().is_some_and(|s| is_text(s, 200))
}

fn is_model_or_null(v: &Value) -> bool {
    v.is_null() || is_model(v)
}

fn is_bool(v: &Value) -> bool {
    v.is_boolean()
}

fn bounded_int(v: &Value, min: u64, max: u64) -> bool {
    v.as_u64().is_some_and(|n| n >= min && n <= max)
}

/// Objet non vide dont chaque champ est connu et valide (`check(champ, valeur)`).
fn strict_object(v: &Value, max_len: usize, check: impl Fn(&str, &Value) -> bool) -> bool {
    v.as_object().is_some_and(|m| !m.is_empty() && m.len() <= max_len && m.iter().all(|(k, v)| check(k, v)))
}

fn provider_entry(v: &Value) -> bool {
    strict_object(v, 6, |k, v| match k {
        "enabled" => is_bool(v),
        "modelId" => is_model(v),
        "lightModelId" | "strongModelId" => is_model_or_null(v),
        "endpointUrl" => v.is_null() || v.as_str().is_some_and(|s| is_url(s, 512, true)),
        "gatewayUrl" => v.is_null() || v.as_str().is_some_and(|s| is_url(s, 255, false)),
        _ => false,
    })
}

fn runtime_object(v: &Value) -> bool {
    strict_object(v, 4, |k, v| match k {
        "enabled" => is_bool(v),
        "maxDelegationDays" => bounded_int(v, 1, 30),
        "toolPolicy" => strict_object(v, 100, |tool, p| {
            is_tool_name(tool) && p.as_str().is_some_and(|p| matches!(p, "ask" | "auto" | "deny"))
        }),
        "limits" => strict_object(v, LIMIT_KEYS.len(), |key, n| {
            LIMIT_KEYS.contains(&key) && bounded_int(n, 1, MAX_SAFE_INTEGER)
        }),
        _ => false,
    })
}

fn kind_list(v: &Value) -> bool {
    v.as_array().is_some_and(|items| {
        let mut seen = std::collections::BTreeSet::new();
        items.len() <= 10 && items.iter().all(|k| k.as_str().is_some_and(|k| is_slug(k) && seen.insert(k)))
    })
}

fn ai_config(args: &Map<String, Value>) -> bool {
    !args.is_empty()
        && args.iter().all(|(k, v)| match k.as_str() {
            "providers" => strict_object(v, 10, |id, entry| is_slug(id) && provider_entry(entry)),
            "defaultProvider" => v.as_str().is_some_and(is_slug),
            "reasoningEffort" => v.as_str().is_some_and(|e| matches!(e, "low" | "medium" | "high")),
            "personalProviders" => strict_object(v, 1, |f, list| f == "allowedKinds" && kind_list(list)),
            "runtime" => runtime_object(v),
            _ => false,
        })
}

fn policy_update(args: &Map<String, Value>) -> bool {
    let list = |f: &str| args.get(f).and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    let (add, remove) = (list("addMemberIds"), list("removeMemberIds"));
    let any = args.contains_key("mode") || !add.is_empty() || !remove.is_empty();
    let overlap = add.iter().any(|a| remove.contains(a));
    any && !overlap && add.len().saturating_add(remove.len()) <= 100
}

fn upsert(args: &Map<String, Value>, refs: Option<&Map<String, Value>>) -> bool {
    let has = |f: &str| args.contains_key(f) || refs.is_some_and(|r| r.contains_key(f));
    let urls_ok = args.get("endpointUrl").is_none_or(|v| v.as_str().is_some_and(|s| is_url(s, 512, true)))
        && args.get("gatewayUrl").is_none_or(|v| v.as_str().is_some_and(|s| is_url(s, 255, false)))
        && args.get("lightModelId").is_none_or(is_model_or_null)
        && args.get("strongModelId").is_none_or(is_model_or_null);
    if !urls_ok || args.get("kind").and_then(Value::as_str).is_some_and(|k| !is_slug(k)) {
        return false;
    }
    if has("providerId") {
        // Modification : le type ne change jamais ; au moins un champ à modifier.
        !has("kind") && args.keys().any(|k| k != "providerId")
    } else {
        // Création : type, libellé et modèle ; `custom` a une adresse, `gateway` une passerelle (07 §13).
        let kind = args.get("kind").and_then(Value::as_str);
        has("label")
            && has("modelId")
            && match kind {
                Some("custom") => args.contains_key("endpointUrl"),
                Some("gateway") => args.contains_key("gatewayUrl"),
                Some(_) => true,
                None => false,
            }
    }
}

/// Contrôles propres aux `kind` de configuration, après le contrôle champ par champ du schéma
/// (`check_arg`) : structure des champs `Json`, règles croisées, et **aucune clé** (nom de champ ou
/// valeur qui ressemble à un secret, PC148). `true` pour un autre kind.
#[must_use]
pub fn check_args(kind: ActionKind, args: &Map<String, Value>, refs: Option<&Map<String, Value>>) -> bool {
    if !kind.is_config() {
        return true;
    }
    if carries_secret(&Value::Object(args.clone())) {
        return false;
    }
    match kind {
        ActionKind::OrgModulesUpdate => args
            .get("modules")
            .is_some_and(|m| strict_object(m, MODULES.len(), |k, v| MODULES.contains(&k) && is_bool(v))),
        ActionKind::OrgAiConfigUpdate => ai_config(args),
        ActionKind::OrgAiPolicyUpdate => policy_update(args),
        ActionKind::OrgAiKeySet => args.get("provider").and_then(Value::as_str).is_some_and(is_slug),
        ActionKind::PersonalProviderUpsert => upsert(args, refs),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_detectes() {
        assert!(looks_like_secret("voici ma clé sk-proj-AbCdEf0123456789xyzXYZ"));
        assert!(looks_like_secret(concat!("AI", "zaSyD-abcdefghijklmnopqrstuvwxyz12345")));
        assert!(looks_like_secret("k=Xq7pL2mN9vB4cR8tY1wE6uI3oP5aS0dF"));
        assert!(!looks_like_secret("cm3threadexample000000001"), "identifiant cuid");
        assert!(!looks_like_secret("7d3f2c1e-8a4b-4c6d-9e0f-1a2b3c4d5e6f"), "UUID");
        assert!(!looks_like_secret("mistral-small-latest"));
        assert!(!looks_like_secret("sk-court"), "préfixe mais trop court");
    }

    #[test]
    fn champs_de_cle_refuses_a_toute_profondeur() {
        let v = serde_json::json!({ "providers": { "openai": { "apiKey": "x" } } });
        assert!(carries_secret(&v));
        let v = serde_json::json!({ "runtime": { "toolPolicy": { "secret": "ask" } } });
        assert!(carries_secret(&v));
        let v = serde_json::json!({ "providers": { "openai": { "api_key": "x" } } });
        assert!(carries_secret(&v));
        let v = serde_json::json!({ "providers": { "openai": { "enabled": true } } });
        assert!(!carries_secret(&v));
    }
}
