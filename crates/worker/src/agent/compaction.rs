//! Compactage du contexte (docs/plan/15 §4.1) : quand le contexte dépasse 70 % de la fenêtre (ou la moitié de
//! `maxTokensPerTurn`), les tours anciens sont remplacés, **dans le contexte envoyé au modèle seulement**, par un
//! résumé. Le transcript complet reste ; le résumé y est un message `cmp-…` ([`crate::history`], qui décide quoi
//! garder et porte les invariants). Ce module fait l'appel au résumeur et l'enregistrement.
//!
//! - Le résumeur n'a **aucun outil** : un texte de tiers qu'il lirait ne peut rien déclencher.
//! - Échec du résumeur (erreur, délai, résumé vide) : **rien n'est retiré** ; nouvel essai quelques messages plus
//!   tard. Un contexte trop grand échoue alors comme avant (erreur du fournisseur), jamais par perte silencieuse.
//! - Le palier `light` (§6.4) n'est pas encore câblé au worker (`init` ne porte pas les paliers) : le résumé est
//!   fait par le modèle de la conversation, avec un effort `low`.

use std::time::{Duration, Instant};

use runtime_protocol::pipe::ReasoningEffort;
use serde_json::json;

use super::{Agent, Stop, log, now, usage_json, uuid};
use crate::history::{self, Budget, COMPACTION_PREFIX};
use crate::model_router::DEFAULT_CONTEXT_TOKENS;
use crate::provider::{ChatMessage, ChatRequest, LlmEvent, Usage};
use crate::transcript::{Message, Role};

/// Délai d'un appel au résumeur.
const SUMMARY_TIMEOUT: Duration = Duration::from_secs(90);
/// Tokens de sortie du résumé.
const SUMMARY_OUTPUT_TOKENS: u64 = 1_500;
/// Messages à attendre avant un nouvel essai après un échec ou une coupe impossible.
const RETRY_AFTER_MESSAGES: usize = 6;
/// Texte du résumé reçu au plus (le résumé accepté est borné à [`history::SUMMARY_MAX_CHARS`]).
const RECEIVE_MAX: usize = 64_000;

impl Agent {
    /// Caractères fixes de chaque requête (prompt système et définitions d'outils).
    fn fixed_chars(&self) -> usize {
        let tools: usize =
            self.llm_tools.iter().map(|t| t.description.len().saturating_add(t.parameters.to_string().len())).sum();
        self.system_prompt().map_or(0, |s| s.len()).saturating_add(tools)
    }

    /// Compacte le contexte s'il dépasse le seuil, avant un appel au modèle.
    pub(super) async fn maybe_compact(&mut self) -> Result<(), Stop> {
        if self.compaction_retry_at > self.messages.len() {
            return Ok(());
        }
        let threshold = history::threshold_tokens(
            self.init.llm.context_tokens.unwrap_or(DEFAULT_CONTEXT_TOKENS),
            self.init.limits.max_tokens_per_turn,
        );
        let att = self.history_attachments();
        let chars = history::context_chars(&self.messages, &att).saturating_add(self.fixed_chars());
        if history::tokens_of(chars) <= threshold {
            return Ok(());
        }
        let threshold_chars = usize::try_from(threshold.saturating_mul(4)).unwrap_or(usize::MAX);
        let budget = Budget { tail_chars: threshold_chars / 3, min_gain_chars: threshold_chars / 5 };
        let pending = self.pending.as_ref().map(|p| p.id.as_str());
        let Some(plan) = history::plan(&self.messages, pending, budget, &att) else {
            self.compaction_retry_at = self.messages.len().saturating_add(RETRY_AFTER_MESSAGES);
            return Ok(());
        };
        let Some((text, usage)) = self.summarize(&plan.input).await? else {
            self.compaction_retry_at = self.messages.len().saturating_add(RETRY_AFTER_MESSAGES);
            self.link.send(log("warn", "compaction_failed", &[])).await?;
            return Ok(());
        };
        let mut m = Message::new(format!("{COMPACTION_PREFIX}{}", uuid()), Role::Assistant, now());
        m.content = Some(text);
        m.usage = usage.map(usage_json);
        if plan.cut > self.messages.len() {
            return Ok(());
        }
        self.messages.insert(plan.cut, m);
        // Les éléments jamais résumés (plans, étapes, actions) peuvent à eux seuls dépasser le seuil : sans ceci, on
        // redemanderait un résumé à chaque tranche de messages.
        if history::tokens_of(history::context_chars(&self.messages, &att).saturating_add(self.fixed_chars()))
            > threshold
        {
            self.compaction_retry_at = self.messages.len().saturating_add(RETRY_AFTER_MESSAGES);
        }
        // Enregistré tout de suite : la frontière fait partie du transcript, une reprise reconstruit le même contexte.
        self.persist("running", None).await?;
        self.link.send(log("info", "compacted", &[("dropped", json!(plan.dropped))])).await?;
        Ok(())
    }

    /// Un appel au modèle, sans outil, qui résume `input` (une donnée `<untrusted>`).
    async fn summarize(&mut self, input: &str) -> Result<Option<(String, Option<Usage>)>, Stop> {
        let Some(socket) = self.socket.clone() else { return Ok(None) };
        let bearer = self.gateway_ticket(false).await?;
        if self.not_configured {
            return Ok(None);
        }
        let req = ChatRequest {
            model: self.init.llm.model.clone(),
            system: history::SUMMARY_SYSTEM.to_owned(),
            messages: vec![ChatMessage::User { content: input.to_owned() }],
            tools: Vec::new(),
            reasoning_effort: ReasoningEffort::Low,
            max_output_tokens: self.init.limits.max_output_tokens_per_call.min(SUMMARY_OUTPUT_TOKENS),
            bearer,
        };
        let adapter = std::sync::Arc::clone(&self.adapter);
        let mut text = String::new();
        let mut usage: Option<Usage> = None;
        let t0 = Instant::now();
        let r = tokio::time::timeout(
            SUMMARY_TIMEOUT,
            crate::provider::stream_completion(&socket, adapter.as_ref(), &req, |ev| {
                match ev {
                    LlmEvent::Text(t) => text.push_str(&t),
                    LlmEvent::Usage(u) => usage = Some(u),
                    _ => {}
                }
                text.len() < RECEIVE_MAX
            }),
        )
        .await;
        let latency = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        if !matches!(r, Ok(Ok(()))) {
            self.counters.llm_call(latency, None, None);
            return Ok(None);
        }
        self.counters.llm_call(latency, usage.as_ref(), self.init.llm.pricing.as_ref());
        if let Some(u) = &usage {
            self.conv_tokens = self.conv_tokens.saturating_add(u.total());
        }
        Ok(history::clean_summary(&text).map(|t| (t, usage)))
    }
}
