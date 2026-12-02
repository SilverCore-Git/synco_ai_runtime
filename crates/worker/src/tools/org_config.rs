//! Configuration de l'org par la conversation (L17-conf, 15 §13, PC147 à PC150), côté worker.
//!
//! - **Lecture** : `read_org_settings` est un outil `server` du manifeste (non mutant, `R0`), exécuté par
//!   l'API au nom de l'utilisateur comme tout outil `server` (04 §5) ; la réponse ne contient jamais de clé.
//! - **Modification** : seulement par `propose_actions`, avec les `kind` de configuration (12 §4.2 bis),
//!   **toujours** exécutés par l'appareil après le clic de l'utilisateur, en mode plan comme en mode
//!   autonome (PC149). Le worker n'a aucune route d'écriture de ces réglages (04 §4.2) : l'outil client
//!   `change_org_settings` du manifeste est `device_only` (régimes `server` et `client`), donc retiré de la
//!   liste du modèle ; s'il est appelé quand même, il est refusé ici avec la marche à suivre.

use serde_json::{Value, json};
use synco_e2ee::plan::config::CONFIG_TOOL;

use super::{Outcome, ToolCtx};

/// Aucun outil de configuration n'est exécuté par le worker.
pub const HANDLED: [&str; 0] = [];

/// Refus explicite de `change_org_settings` : un réglage se propose dans un plan.
pub async fn run(_ctx: &ToolCtx<'_>, name: &str, _args: &Value) -> Option<Outcome> {
    (name == CONFIG_TOOL).then(refusal)
}

/// Résultat donné au modèle s'il appelle l'outil client de configuration dans le runtime.
#[must_use]
pub fn refusal() -> Outcome {
    Outcome::Failed(json!({
        "error": "tool_unavailable_in_runtime",
        "tool": CONFIG_TOOL,
        "note": "Ici, un changement de réglage se propose dans un plan : appelle propose_actions avec les kinds de configuration (org.*, personal_provider.*, ai.self.opt_in). L'utilisateur valide chaque changement sur son appareil, qui l'exécute. Ne demande jamais de clé d'API dans la conversation : propose org.ai.key.set ou personal_provider.key.set.",
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use runtime_protocol::pipe::{PlanMode, ToolPolicy};
    use serde_json::json;

    use super::super::{Decision, decide, llm_tools, parse_manifest};

    fn manifest() -> Vec<super::super::ToolSpec> {
        parse_manifest(&json!({ "version": 1, "tools": [
            { "name": "read_org_settings", "description": "Lire les réglages", "category": "server", "mutating": false,
              "interactive": false, "risk": "R0", "sensitive": false, "defaultPolicy": "auto", "runtime": "yes",
              "parameters": { "type": "object" } },
            { "name": "change_org_settings", "description": "Changer un réglage", "category": "client", "mutating": true,
              "interactive": false, "risk": "RP", "sensitive": true, "defaultPolicy": "ask", "runtime": "device_only",
              "parameters": { "type": "object" } } ] }))
    }

    #[test]
    fn lecture_proposee_ecriture_jamais_executee_par_le_worker() {
        let specs = manifest();
        // Même une politique d'org `auto` (écrite avant la règle, ou forgée) ne rend pas l'outil exécutable.
        let policy = BTreeMap::from([("change_org_settings".to_owned(), ToolPolicy::Auto)]);
        for plan in [None, Some(PlanMode::Plan), Some(PlanMode::Auto)] {
            let names: Vec<String> = llm_tools(&specs, &policy, plan).into_iter().map(|t| t.name).collect();
            assert!(names.contains(&"read_org_settings".to_owned()), "{plan:?}");
            assert!(!names.contains(&"change_org_settings".to_owned()), "{plan:?} : outil d'appareil seulement");
        }
        let write = specs.iter().find(|s| s.name == "change_org_settings");
        // Ni confirmation ni exécution : refusé d'emblée (relecture m10), même sous une politique `auto`.
        assert_eq!(decide(write, &policy), Decision::Unavailable, "jamais exécuté par le worker");
        assert_eq!(decide(write, &BTreeMap::new()), Decision::Unavailable);
        let read = specs.iter().find(|s| s.name == "read_org_settings");
        assert_eq!(decide(read, &BTreeMap::new()), Decision::Auto);
    }

    #[test]
    fn refus_explicite() {
        let super::Outcome::Failed(v) = super::refusal() else { panic!("refus attendu") };
        assert_eq!(v["error"], "tool_unavailable_in_runtime");
        assert!(v["note"].as_str().is_some_and(|n| n.contains("propose_actions")));
    }
}
