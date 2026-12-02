//! Métriques **sans contenu** remontées au superviseur (docs/plan/06 §5) : compteurs, tokens, coût
//! estimé, latences, durée du tour. Aucun texte, nom de fichier ni argument d'outil.

use std::collections::BTreeMap;
use std::time::Instant;

use runtime_protocol::pipe::{Latency, Metrics, Pricing};

use crate::model_router::Tier;
use crate::provider::Usage;

/// Plafond du palier le plus cher par tour (`maxStrongTokensPerTurn`, 09 §2) : valeur par défaut, abaissable par l'org.
pub const DEFAULT_MAX_STRONG_TOKENS_PER_TURN: u64 = 100_000;

/// Tokens d'un couple (modèle, palier) : base des statistiques par modèle et par palier (PC51, 15 §6.8). Aucun
/// contenu, aucun coût en euros pondéré par palier en v1 (PC79).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TierTokens {
    /// Appels au fournisseur.
    pub calls: u64,
    /// Tokens d'entrée.
    pub prompt_tokens: u64,
    /// Tokens de sortie.
    pub completion_tokens: u64,
}

/// Compteurs d'un worker.
#[derive(Debug, Default)]
pub struct Counters {
    /// Valeurs courantes.
    pub m: Metrics,
    latencies: Vec<u64>,
    turn_start: Option<Instant>,
    /// Tokens par (palier, modèle) sur la vie du worker : parent, enfants, compactage, titre et repli (15 §6.8).
    by_tier: BTreeMap<(Tier, String), TierTokens>,
    /// Tokens du palier `strong` dans le tour courant (plafond `maxStrongTokensPerTurn`).
    strong_turn_tokens: u64,
}

impl Counters {
    /// Début d'un tour.
    pub fn start_turn(&mut self) {
        self.strong_turn_tokens = 0;
        self.m.turn = self.m.turn.saturating_add(1);
        self.turn_start = Some(Instant::now());
    }

    /// Fin d'un tour.
    pub fn end_turn(&mut self) {
        if let Some(s) = self.turn_start.take() {
            self.m.turn_duration_ms = u64::try_from(s.elapsed().as_millis()).unwrap_or(u64::MAX);
        }
    }

    /// Appel au fournisseur terminé.
    pub fn llm_call(&mut self, latency_ms: u64, usage: Option<&Usage>, pricing: Option<&Pricing>) {
        self.m.llm_calls = self.m.llm_calls.saturating_add(1);
        self.m.steps = self.m.steps.saturating_add(1);
        self.latencies.push(latency_ms);
        if self.latencies.len() > 1024 {
            self.latencies.remove(0);
        }
        let mut sorted = self.latencies.clone();
        sorted.sort_unstable();
        let p50 = sorted.get(sorted.len() / 2).copied().unwrap_or(0);
        let max = sorted.last().copied().unwrap_or(0);
        self.m.llm_latency_ms = Latency { p50, max };
        if let Some(u) = usage {
            let p = u.prompt_tokens.unwrap_or(0);
            let c = u.completion_tokens.unwrap_or(0);
            self.m.prompt_tokens = self.m.prompt_tokens.saturating_add(p);
            self.m.completion_tokens = self.m.completion_tokens.saturating_add(c);
            self.m.reasoning_tokens = self.m.reasoning_tokens.saturating_add(u.reasoning_tokens.unwrap_or(0));
            if let Some(pr) = pricing {
                // € par million de tokens × tokens = micro-euros.
                self.m.cost_eur_micro = self.m.cost_eur_micro.saturating_add(cost_micro(p, pr.input_per_m_tok));
                self.m.cost_eur_micro = self.m.cost_eur_micro.saturating_add(cost_micro(c, pr.output_per_m_tok));
            }
        }
    }

    /// Impute un appel au couple (`tier`, `model`) : alimente les statistiques par modèle et par palier et le plafond
    /// `strong` du tour. À appeler avec le même `usage` que [`Self::llm_call`] (tout est imputé au tour et à la
    /// conversation du parent : un seul compteur, 15 §6.8).
    pub fn record_tier(&mut self, tier: Tier, model: &str, usage: Option<&Usage>) {
        let p = usage.and_then(|u| u.prompt_tokens).unwrap_or(0);
        let c = usage.and_then(|u| u.completion_tokens).unwrap_or(0);
        let e = self.by_tier.entry((tier, model.to_owned())).or_default();
        e.calls = e.calls.saturating_add(1);
        e.prompt_tokens = e.prompt_tokens.saturating_add(p);
        e.completion_tokens = e.completion_tokens.saturating_add(c);
        if tier == Tier::Strong {
            self.strong_turn_tokens = self.strong_turn_tokens.saturating_add(p).saturating_add(c);
        }
    }

    /// Tokens restants sous le plafond `strong` du tour (0 = atteint : le routeur retombe sur `main`).
    #[must_use]
    pub fn strong_tokens_left(&self, ceiling: u64) -> u64 {
        ceiling.saturating_sub(self.strong_turn_tokens)
    }

    /// Tokens par (palier, modèle), pour la trame `usage` et les statistiques.
    pub fn tier_tokens(&self) -> impl Iterator<Item = (Tier, &str, TierTokens)> {
        self.by_tier.iter().map(|((t, m), v)| (*t, m.as_str(), *v))
    }

    /// Appel d'outil (`error` : résultat d'erreur).
    pub fn tool(&mut self, error: bool) {
        self.m.tool_calls = self.m.tool_calls.saturating_add(1);
        if error {
            self.m.tool_errors = self.m.tool_errors.saturating_add(1);
        }
    }
}

#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "arrondi borné d'un coût positif"
)]
fn cost_micro(tokens: u64, eur_per_mtok: f64) -> u64 {
    if !eur_per_mtok.is_finite() || eur_per_mtok <= 0.0 {
        return 0;
    }
    let v = (tokens as f64) * eur_per_mtok;
    if v >= u64::MAX as f64 { u64::MAX } else { v.round() as u64 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cout_et_latences() {
        let mut c = Counters::default();
        let pr = Pricing { input_per_m_tok: 2.5, output_per_m_tok: 10.0 };
        c.llm_call(
            100,
            Some(&Usage { prompt_tokens: Some(1000), completion_tokens: Some(100), ..Usage::default() }),
            Some(&pr),
        );
        c.llm_call(300, None, Some(&pr));
        assert_eq!(c.m.cost_eur_micro, 2500 + 1000);
        assert_eq!(c.m.llm_latency_ms, Latency { p50: 300, max: 300 });
        assert_eq!(c.m.llm_calls, 2);
        assert_eq!(cost_micro(5, f64::NAN), 0);
    }

    #[test]
    fn tokens_par_palier_et_plafond_strong() {
        let mut c = Counters::default();
        let u = |p, o| Usage { prompt_tokens: Some(p), completion_tokens: Some(o), ..Usage::default() };
        c.start_turn();
        c.record_tier(Tier::Main, "m", Some(&u(1_000, 100)));
        c.record_tier(Tier::Light, "l", Some(&u(50, 5)));
        c.record_tier(Tier::Strong, "s", Some(&u(60_000, 30_000)));
        assert_eq!(c.strong_tokens_left(DEFAULT_MAX_STRONG_TOKENS_PER_TURN), 10_000);
        c.record_tier(Tier::Strong, "s", Some(&u(9_000, 2_000)));
        assert_eq!(
            c.strong_tokens_left(DEFAULT_MAX_STRONG_TOKENS_PER_TURN),
            0,
            "plafond dépassé : jamais de valeur négative"
        );
        let all: Vec<_> = c.tier_tokens().collect();
        assert_eq!(
            all,
            [
                (Tier::Light, "l", TierTokens { calls: 1, prompt_tokens: 50, completion_tokens: 5 }),
                (Tier::Main, "m", TierTokens { calls: 1, prompt_tokens: 1_000, completion_tokens: 100 }),
                (Tier::Strong, "s", TierTokens { calls: 2, prompt_tokens: 69_000, completion_tokens: 32_000 }),
            ]
        );
        // Un nouveau tour rend son plafond au palier `strong` ; les totaux par palier restent.
        c.start_turn();
        assert_eq!(c.strong_tokens_left(DEFAULT_MAX_STRONG_TOKENS_PER_TURN), DEFAULT_MAX_STRONG_TOKENS_PER_TURN);
        assert_eq!(c.tier_tokens().count(), 3);
    }
}
