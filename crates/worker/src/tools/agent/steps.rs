//! `update_steps` (docs/plan/15 §1.3) : liste d'étapes visibles, tenue par l'agent. Purement **informative** :
//! aucun effet sur l'organisation, aucun accord (le plan d'action, lui, engage). Ce module ne contient que la
//! validation, pure et sans entrée-sortie ; la boucle d'agent clôt l'appel et émet la trame `steps` (05 §5.3).
//!
//! Format (même validation que `synco_api/src/services/ai/tools/agent.ts`, vecteurs `steps-cases.json`) :
//! - `steps` : au plus [`MAX_STEPS`] étapes ; la liste **remplace** la précédente (idempotent, pas de diff) ;
//! - `id` : 1 à [`MAX_ID`] caractères `[a-z0-9]`, unique ; `title` : 1 à [`MAX_TITLE`] caractères ;
//! - `state` : `pending | in_progress | done | skipped | failed` ;
//! - au plus **une** étape `in_progress` hors étapes portées par des sous-agents (`subagentIds`) ;
//! - `planRef` (identifiant d'un plan d'action) et `subagentIds` : liens facultatifs, jamais un accord ;
//! - caractères invisibles, de contrôle, bidirectionnels ou « tag » refusés (PC111), sans nettoyage.

use serde_json::{Map, Value};
use synco_e2ee::message::has_hidden_chars;

/// Nom de l'outil.
pub const UPDATE_STEPS: &str = "update_steps";
/// Nombre maximal d'étapes.
pub const MAX_STEPS: usize = 20;
/// Longueur maximale d'un titre (caractères).
pub const MAX_TITLE: usize = 120;
/// Longueur maximale d'un identifiant d'étape.
pub const MAX_ID: usize = 16;
/// Nombre maximal de sous-agents liés à une étape.
pub const MAX_SUBAGENTS: usize = 8;
/// Longueur maximale d'un `planRef`.
const MAX_PLAN_REF: usize = 64;

/// État d'une étape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// À faire.
    Pending,
    /// En cours.
    InProgress,
    /// Faite.
    Done,
    /// Écartée.
    Skipped,
    /// Échouée.
    Failed,
}

impl State {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "in_progress" => Some(Self::InProgress),
            "done" => Some(Self::Done),
            "skipped" => Some(Self::Skipped),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Liste acceptée : compteurs de la trame `steps` (clairs, flux direct seulement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// Étapes closes (`done` ou `skipped`).
    pub done: usize,
    /// Nombre d'étapes.
    pub total: usize,
}

/// Refus : code stable et sans contenu (jamais le texte fautif).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

fn id_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn step(o: &Map<String, Value>) -> Result<(String, State, bool), Invalid> {
    if o.keys().any(|k| !matches!(k.as_str(), "id" | "title" | "state" | "subagentIds" | "planRef")) {
        return Err(Invalid("unknown_field"));
    }
    let id = o.get("id").and_then(Value::as_str).filter(|s| id_ok(s, MAX_ID)).ok_or(Invalid("bad_id"))?;
    let title = o.get("title").and_then(Value::as_str).ok_or(Invalid("bad_title"))?;
    if title.trim().is_empty() || title.chars().count() > MAX_TITLE {
        return Err(Invalid("bad_title"));
    }
    if has_hidden_chars(title) || title.chars().any(|c| c == '\n' || c == '\t') {
        return Err(Invalid("hidden_chars"));
    }
    let state = o.get("state").and_then(Value::as_str).and_then(State::parse).ok_or(Invalid("bad_state"))?;
    let carried = match o.get("subagentIds") {
        None => false,
        Some(v) => {
            let a = v.as_array().filter(|a| a.len() <= MAX_SUBAGENTS).ok_or(Invalid("bad_subagents"))?;
            if !a.iter().all(|x| x.as_str().is_some_and(|s| id_ok(s, MAX_ID))) {
                return Err(Invalid("bad_subagents"));
            }
            !a.is_empty()
        }
    };
    if let Some(v) = o.get("planRef") {
        let ok = v.as_str().is_some_and(|s| {
            !s.is_empty()
                && s.chars().count() <= MAX_PLAN_REF
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        });
        if !ok {
            return Err(Invalid("bad_plan_ref"));
        }
    }
    Ok((id.to_owned(), state, carried))
}

/// Valide les arguments d'un appel `update_steps`.
///
/// # Errors
/// [`Invalid`] avec un code stable (`bad_steps`, `too_many_steps`, `bad_id`, `duplicate_id`, `bad_title`,
/// `hidden_chars`, `bad_state`, `bad_subagents`, `bad_plan_ref`, `unknown_field`, `several_in_progress`).
pub fn validate(args: &Value) -> Result<Summary, Invalid> {
    let list = args.get("steps").and_then(Value::as_array).ok_or(Invalid("bad_steps"))?;
    if list.len() > MAX_STEPS {
        return Err(Invalid("too_many_steps"));
    }
    let mut ids: Vec<String> = Vec::new();
    let (mut done, mut busy) = (0usize, 0usize);
    for s in list {
        let (id, state, carried) = step(s.as_object().ok_or(Invalid("bad_steps"))?)?;
        if ids.contains(&id) {
            return Err(Invalid("duplicate_id"));
        }
        ids.push(id);
        match state {
            State::Done | State::Skipped => done = done.saturating_add(1),
            State::InProgress if !carried => busy = busy.saturating_add(1),
            _ => {}
        }
    }
    if busy > 1 {
        return Err(Invalid("several_in_progress"));
    }
    Ok(Summary { done, total: list.len() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cases() -> Value {
        serde_json::from_str(include_str!("../../../../../docs/plan/vectors/steps-cases.json")).unwrap()
    }

    #[test]
    fn rejeu_de_steps_cases() {
        let v = cases();
        let all = v["cases"].as_array().unwrap();
        assert!(all.len() >= 15);
        for c in all {
            let name = c["name"].as_str().unwrap();
            let got = validate(&c["args"]);
            if c["expect"] == "ok" {
                let s = got.unwrap_or_else(|e| panic!("{name} : {e:?}"));
                let n = |k: &str| usize::try_from(c[k].as_u64().unwrap()).unwrap();
                assert_eq!((s.done, s.total), (n("done"), n("total")), "{name}");
            } else {
                assert_eq!(got.unwrap_err().0, c["code"].as_str().unwrap(), "{name}");
            }
        }
    }

    #[test]
    fn la_liste_vide_est_permise_et_remplace() {
        assert_eq!(validate(&json!({ "steps": [] })).unwrap(), Summary { done: 0, total: 0 });
    }
}
