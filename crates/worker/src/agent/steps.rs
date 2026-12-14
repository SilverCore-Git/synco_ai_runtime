//! Trame `steps` après un `update_steps` valide (docs/plan/15 §1.3, 05 §5.3). La validation vit dans
//! `tools::agent::steps` ; l'appel est clos et enregistré comme tout appel d'outil (transcript chiffré `CK`) :
//! la liste se **reconstruit** donc du transcript à chaque reprise, et l'API n'en voit ni le texte ni le nombre.

use serde_json::Value;

use super::{Agent, Stop};
use crate::tools::agent::steps::{self, UPDATE_STEPS};
use crate::transcript::ToolCall;

impl Agent {
    /// `update_steps` est-il offert au modèle ? (absent du manifeste, ou `deny` : le prompt n'en parle pas.)
    pub(super) fn steps_offered(&self) -> bool {
        self.llm_tools.iter().any(|t| t.name == UPDATE_STEPS)
    }

    /// Émet la trame `steps` d'un appel qui vient de réussir. Un appel invalide n'a rien émis (aucun effet).
    pub(super) async fn emit_steps(&mut self, message_id: &str, tc: &ToolCall) -> Result<(), Stop> {
        if let Ok(s) = steps::validate(&tc.arguments) {
            let args: &Value = &tc.arguments;
            self.em.steps(message_id, &tc.id, s.done, s.total, args).await?;
        }
        Ok(())
    }
}
