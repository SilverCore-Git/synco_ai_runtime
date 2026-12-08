//! Injection de la mémoire de l'utilisateur dans le prompt système du **parent** (docs/plan/15 §4.3-§4.4).
//!
//! Bloc disjoint (L17-mem-rt) : la lecture et le choix des souvenirs vivent dans [`crate::memory`]. Un worker sans
//! `MK` (politique `agent_memory` fermée, PC146 ; ancien client ; runtime ancien) n'injecte rien et ne fait aucune
//! requête. Un enfant ne passe jamais ici (`child::run` est une autre boucle, sans `MK`).

use serde_json::json;

use super::{Agent, log};
use crate::memory;
use crate::transcript::Role;

impl Agent {
    /// Accorde les souvenirs gardés à la `MK` détenue, et les relit si besoin (nouvelle version de `MK`, ou dernière
    /// lecture plus vieille que [`memory::TTL`]).
    pub(super) async fn refresh_memory(&mut self) {
        let mk = self.link.with_keys(|k| k.memory());
        if !self.memory.reconcile(mk.as_ref().map(|(v, _)| *v), std::time::Instant::now()) {
            return;
        }
        let Some(mk) = mk else { return };
        let f = memory::fetch(&self.api, &mk, &self.init.org_id, &self.init.user_id).await;
        let count = f.memories.len();
        // Refus de l'API ou lecture impossible : rien d'injecté, relecture après le TTL (jamais définitif).
        self.memory.set(mk.0, if f.unavailable { Vec::new() } else { f.memories }, std::time::Instant::now());
        let _ = self
            .link
            .send(log(
                "info",
                "memory_loaded",
                &[("count", json!(count)), ("skipped", json!(f.skipped)), ("unavailable", json!(f.unavailable))],
            ))
            .await;
    }

    /// Bloc `[MÉMOIRE DE L'UTILISATEUR]` pour le tour, choisi d'après le dernier message de l'utilisateur.
    pub(super) fn memory_block(&self) -> Option<(String, usize)> {
        let query = self
            .messages
            .iter()
            .rev()
            .find(|m| matches!(m.role, Role::User))
            .and_then(|m| m.content.as_deref())
            .unwrap_or_default();
        self.memory.block_for(query)
    }
}
