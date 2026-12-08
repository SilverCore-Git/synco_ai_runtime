//! Outils `client` du domaine `agent` exécutés par le worker. Le domaine déclare ses noms dans [`HANDLED`] et les
//! exécute dans [`run`], sans toucher à `mod.rs`.
//!
//! - `update_steps` (15 §1) : liste d'étapes visibles, purement informative. [`run`] ne fait que **valider** ;
//!   la boucle d'agent émet la trame `steps` après la clôture de l'appel.
//! - `propose_memory` (15 §4.4, PC134) : le modèle **propose** un souvenir, il n'écrit rien ; [`run`] valide les
//!   arguments et répond `{ "status": "proposed" }`, sans aller-retour vers l'API (le texte n'y va jamais en clair).
//!   La carte « Retenir » de l'app, sur un clic, écrit seule.
//! - `spawn_subagent` (15 §2.2) : la boucle d'agent du parent l'exécute ([`spawn`] contrôle ses arguments) ; il
//!   figure dans [`HANDLED`] pour être proposé au modèle, jamais exécuté par [`run`].

pub mod memory;
pub mod model_access;
pub mod spawn;
pub mod steps;

use serde_json::{Value, json};

use super::{Outcome, ToolCtx};

/// Noms des outils `client` de ce domaine que le worker sait exécuter.
pub const HANDLED: [&str; 3] = [steps::UPDATE_STEPS, spawn::SPAWN_SUBAGENT, memory::PROPOSE_MEMORY];

/// Exécute l'outil `name` s'il appartient à ce domaine, `None` sinon.
pub async fn run(_ctx: &ToolCtx<'_>, name: &str, args: &Value) -> Option<Outcome> {
    match name {
        steps::UPDATE_STEPS => Some(match steps::validate(args) {
            Ok(s) => Outcome::Done(json!({ "ok": true, "done": s.done, "total": s.total })),
            // Sans effet : la liste précédente reste la seule en vigueur (15 §1.3).
            Err(e) => Outcome::Failed(json!({ "error": "invalid_steps", "reason": e.0 })),
        }),
        memory::PROPOSE_MEMORY => Some(match memory::validate(args) {
            Ok(()) => Outcome::Done(json!({ "status": "proposed" })),
            Err(code) => Outcome::Failed(json!({ "error": code })),
        }),
        _ => None,
    }
}
