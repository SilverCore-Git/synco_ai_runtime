//! `spawn_subagent` (docs/plan/15 §2.2) : contrôle **pur** des arguments donnés par le modèle du parent, avant tout
//! `child_spawn`. Le superviseur recontrôle tout (`children::validate_spawn`) et choisit seul clés, outils et modèle ;
//! ce contrôle-ci rend au modèle une erreur lisible sans aller-retour.
//!
//! - `tier` (proposé par L16) est **retiré** : un argument inconnu, `tier` compris, donne `invalid_arguments`
//!   (désérialisation stricte, aucun ancien format) ;
//! - `refs` : `kind:id`, 20 au plus ; un MP (`dm:`) ou un ticket de support n'est jamais une référence lue par le
//!   runtime (15 §3.5) ;
//! - `input` : profil `analyst` seulement, 32 Kio au plus.

use runtime_protocol::pipe::{ChildModel, ChildProfile};
use serde_json::Value;

/// Nom de l'outil.
pub const SPAWN_SUBAGENT: &str = crate::agent::SPAWN_SUBAGENT;
/// Enfants par tour au plus, côté worker (15 §2.5 ; le superviseur applique aussi `maxSubagentsPerTurn` de l'org).
pub const MAX_PER_TURN: u64 = 8;
/// Titre (caractères).
pub const MAX_TITLE_CHARS: usize = 80;
/// Sous-tâche (caractères).
pub const MAX_TASK_CHARS: usize = 4_000;
/// Ressources.
pub const MAX_REFS: usize = 20;
/// Texte fourni à un `analyst` (octets).
pub const MAX_INPUT_BYTES: usize = 32 * 1024;
/// Code d'erreur de forme.
pub const INVALID: &str = "invalid_arguments";

/// Arguments validés.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnArgs {
    /// Profil.
    pub profile: ChildProfile,
    /// Titre affiché.
    pub title: String,
    /// Sous-tâche.
    pub task: String,
    /// Ressources (`kind:id`), sans doublon.
    pub refs: Vec<String>,
    /// `low`, `medium`, `high`.
    pub difficulty: Option<String>,
    /// Texte fourni (`analyst`).
    pub input: Option<String>,
    /// Autre fournisseur ou modèle (15 §6.6).
    pub model: Option<ChildModel>,
}

fn text(v: &Value, key: &str, max_chars: usize) -> Result<Option<String>, &'static str> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.trim().is_empty() && s.chars().count() <= max_chars => Ok(Some(s.clone())),
        Some(_) => Err(INVALID),
    }
}

/// Profil d'après son nom.
#[must_use]
pub fn profile(name: &str) -> Option<ChildProfile> {
    match name {
        "synco" => Some(ChildProfile::Synco),
        "web" => Some(ChildProfile::Web),
        "analyst" => Some(ChildProfile::Analyst),
        _ => None,
    }
}

/// Contrôle les arguments de `spawn_subagent`.
///
/// # Errors
/// [`INVALID`] pour toute forme refusée.
pub fn validate(args: &Value) -> Result<SpawnArgs, &'static str> {
    let o = args.as_object().ok_or(INVALID)?;
    const KEYS: [&str; 7] = ["profile", "title", "task", "refs", "difficulty", "input", "model"];
    if o.keys().any(|k| !KEYS.contains(&k.as_str())) {
        return Err(INVALID);
    }
    let profile = o.get("profile").and_then(Value::as_str).and_then(profile).ok_or(INVALID)?;
    let title = text(args, "title", MAX_TITLE_CHARS)?.ok_or(INVALID)?;
    let task = text(args, "task", MAX_TASK_CHARS)?.ok_or(INVALID)?;
    let difficulty = match o.get("difficulty") {
        None | Some(Value::Null) => None,
        Some(Value::String(d)) if matches!(d.as_str(), "low" | "medium" | "high") => Some(d.clone()),
        Some(_) => return Err(INVALID),
    };
    let input = match o.get("input") {
        None | Some(Value::Null) => None,
        Some(Value::String(i)) if profile == ChildProfile::Analyst && i.len() <= MAX_INPUT_BYTES => Some(i.clone()),
        Some(_) => return Err(INVALID),
    };
    let mut refs: Vec<String> = Vec::new();
    match o.get("refs") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) if a.len() <= MAX_REFS => {
            for r in a {
                let r = r.as_str().ok_or(INVALID)?;
                let (kind, id) = r.split_once(':').ok_or(INVALID)?;
                let kind_ok = !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
                if !kind_ok || !runtime_protocol::ids::is_identifier(id) || matches!(kind, "dm" | "support") {
                    return Err(INVALID);
                }
                if !refs.iter().any(|x| x == r) {
                    refs.push(r.to_owned());
                }
            }
        }
        Some(_) => return Err(INVALID),
    }
    let model = match o.get("model") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => {
            if m.keys().any(|k| k != "provider" && k != "modelId") {
                return Err(INVALID);
            }
            let provider = m.get("provider").and_then(Value::as_str).filter(|p| (1..=64).contains(&p.len()));
            let model_id = m.get("modelId").and_then(Value::as_str).filter(|p| (1..=512).contains(&p.len()));
            let (Some(provider), Some(model_id)) = (provider, model_id) else { return Err(INVALID) };
            Some(ChildModel { provider: provider.to_owned(), model_id: model_id.to_owned() })
        }
        Some(_) => return Err(INVALID),
    };
    Ok(SpawnArgs { profile, title, task, refs, difficulty, input, model })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn arguments_stricts() {
        let ok = json!({ "profile": "synco", "title": "Salon", "task": "Résume", "refs": ["thread:t1", "thread:t1", "space:w1"], "difficulty": "low" });
        let a = validate(&ok).unwrap();
        assert_eq!(a.profile, ChildProfile::Synco);
        assert_eq!(a.refs, ["thread:t1", "space:w1"]);
        let with = |k: &str, v: Value| {
            let mut x = ok.clone();
            x[k] = v;
            validate(&x)
        };
        // `tier` retiré (15 §2.2) : refusé comme tout champ inconnu.
        assert_eq!(with("tier", json!("strong")), Err(INVALID));
        assert_eq!(with("profile", json!("reader")), Err(INVALID));
        assert_eq!(with("title", json!("x".repeat(81))), Err(INVALID));
        assert_eq!(with("task", json!("")), Err(INVALID));
        assert_eq!(with("task", json!("é".repeat(4_001))), Err(INVALID));
        assert_eq!(with("refs", json!(["dm:d1"])), Err(INVALID));
        assert_eq!(with("refs", json!(["thread:a/b"])), Err(INVALID));
        assert_eq!(with("refs", json!((0..21).map(|i| format!("thread:t{i}")).collect::<Vec<_>>())), Err(INVALID));
        assert_eq!(with("difficulty", json!("extreme")), Err(INVALID));
        // `input` : `analyst` seulement, borné.
        assert_eq!(with("input", json!("texte")), Err(INVALID));
        let analyst = json!({ "profile": "analyst", "title": "t", "task": "x", "input": "texte" });
        assert_eq!(validate(&analyst).unwrap().input.as_deref(), Some("texte"));
        let big = json!({ "profile": "analyst", "title": "t", "task": "x", "input": "a".repeat(MAX_INPUT_BYTES + 1) });
        assert_eq!(validate(&big), Err(INVALID));
        assert_eq!(
            with("model", json!({ "provider": "mistral", "modelId": "large" })).unwrap().model.unwrap().provider,
            "mistral"
        );
        assert_eq!(with("model", json!({ "provider": "mistral", "modelId": "large", "tier": "x" })), Err(INVALID));
        assert_eq!(with("model", json!({ "provider": "" , "modelId": "large" })), Err(INVALID));
    }
}
