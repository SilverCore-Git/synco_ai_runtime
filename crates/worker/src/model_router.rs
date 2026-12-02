//! Routeur de modèle (docs/plan/15 §6.4, PC136, PC141) : **fonction pure** qui choisit le palier (`light`,
//! `main`, `strong`) d'une sous-tâche selon sa difficulté, sans appel de modèle pour classer. Même entrée, même
//! sortie ; le routeur ne choisit **jamais** hors de la liste de l'admin (les trois modèles viennent de
//! `llm-policy`, [`runtime_protocol::api::PolicyProvider::tier_models`]) ni un autre fournisseur (§6.6 : seule
//! l'autorisation de l'utilisateur envoie une sous-tâche ailleurs).
//!
//! Vecteurs partagés avec `clientAgent.ts` et le régime `server` : `docs/plan/vectors/model-routing.json`.
//!
//! | Usage | Palier |
//! |---|---|
//! | tour de l'agent principal | `main`, toujours (PC141 : jamais changé dans le dos de l'utilisateur) |
//! | compactage, titre | `light` |
//! | enfant `analyst` / `synco` | `low` → `light`, `medium` → `main`, `high` → `strong` |
//! | enfant `web` | au moins `main` ; `high` → `strong` |
//!
//! Puis : contexte estimé > 80 % de la fenêtre du modèle choisi → palier supérieur dont la fenêtre suffit, sinon
//! même palier avec [`Route::needs_compaction`] ; `strong` sans plafond restant → `main`.

use runtime_protocol::pipe::ReasoningEffort;

/// Fenêtre de contexte supposée d'un modèle dont la configuration ne la déclare pas (15 §6.4, prudent).
pub const DEFAULT_CONTEXT_TOKENS: u64 = 32_000;

/// Palier de modèle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// Modèle économique.
    Light,
    /// Modèle habituel de l'org.
    Main,
    /// Modèle puissant.
    Strong,
}

impl Tier {
    /// Nom d'un palier dans les métriques, la trame `usage` et les vecteurs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Main => "main",
            Self::Strong => "strong",
        }
    }

    /// Palier nommé, `None` sinon.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "light" => Some(Self::Light),
            "main" => Some(Self::Main),
            "strong" => Some(Self::Strong),
            _ => None,
        }
    }

    fn above(self) -> Option<Self> {
        match self {
            Self::Light => Some(Self::Main),
            Self::Main => Some(Self::Strong),
            Self::Strong => None,
        }
    }
}

/// Pour quoi on appelle le modèle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usage {
    /// Tour de l'agent principal.
    Turn,
    /// Sous-agent.
    Child,
    /// Compactage de l'historique (§4.1).
    Compaction,
    /// Titre de la conversation.
    Title,
}

/// Profil d'un sous-agent (§2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Lecture et analyse.
    Analyst,
    /// Outils Synco.
    Synco,
    /// Recherche web.
    Web,
}

/// Difficulté donnée par le parent (défaut `medium`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Difficulty {
    /// Facile.
    Low,
    /// Ordinaire.
    #[default]
    Medium,
    /// Difficile.
    High,
}

impl Difficulty {
    /// `low`, `medium`, `high` ; toute autre valeur vaut `medium` (jamais un refus : le parent ne nomme pas de palier).
    #[must_use]
    pub fn parse(s: Option<&str>) -> Self {
        match s {
            Some("low") => Self::Low,
            Some("high") => Self::High,
            _ => Self::Medium,
        }
    }
}

/// Modèles des trois paliers du fournisseur de la conversation (déjà complétés : `absent = main`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierModels {
    /// Palier `light`.
    pub light: String,
    /// Palier `main`.
    pub main: String,
    /// Palier `strong`.
    pub strong: String,
}

impl TierModels {
    /// Un seul modèle pour tout (ancienne politique, régime `client` WebGPU).
    #[must_use]
    pub fn single(model: &str) -> Self {
        Self { light: model.to_owned(), main: model.to_owned(), strong: model.to_owned() }
    }

    /// Modèle d'un palier.
    #[must_use]
    pub fn model(&self, tier: Tier) -> &str {
        match tier {
            Tier::Light => &self.light,
            Tier::Main => &self.main,
            Tier::Strong => &self.strong,
        }
    }
}

/// Entrée du routeur.
#[derive(Debug, Clone, Copy)]
pub struct RouteInput<'a> {
    /// Usage.
    pub usage: Usage,
    /// Profil de l'enfant (ignoré hors `Usage::Child` ; absent pour un enfant = `analyst`).
    pub profile: Option<Profile>,
    /// Difficulté donnée par le parent.
    pub difficulty: Difficulty,
    /// Contexte estimé (octets / 4).
    pub context_tokens: u64,
    /// Tokens restants sous `maxStrongTokensPerTurn` ; 0 = plafond atteint.
    pub strong_tokens_left: u64,
    /// Modèles des paliers.
    pub models: &'a TierModels,
    /// `reasoningEffort` de l'org (ou de l'utilisateur) pour le palier `main`.
    pub main_effort: ReasoningEffort,
}

/// Décision du routeur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// Palier retenu.
    pub tier: Tier,
    /// Modèle du palier (jamais hors de la liste de l'admin).
    pub model: String,
    /// Effort de raisonnement du palier (§6.5).
    pub effort: ReasoningEffort,
    /// Aucun palier dont la fenêtre suffit : compacter avant l'appel, puis rester sur `tier`.
    pub needs_compaction: bool,
}

/// Palier demandé par l'usage et la difficulté, avant les corrections de contexte et de plafond.
#[must_use]
pub const fn requested_tier(usage: Usage, profile: Option<Profile>, difficulty: Difficulty) -> Tier {
    match usage {
        Usage::Turn => Tier::Main,
        Usage::Compaction | Usage::Title => Tier::Light,
        Usage::Child => match (profile, difficulty) {
            (_, Difficulty::High) => Tier::Strong,
            (Some(Profile::Web), _) => Tier::Main,
            (_, Difficulty::Low) => Tier::Light,
            (_, Difficulty::Medium) => Tier::Main,
        },
    }
}

/// Effort de raisonnement d'un palier (§6.5).
#[must_use]
pub const fn effort_of(tier: Tier, main: ReasoningEffort) -> ReasoningEffort {
    match tier {
        Tier::Light => ReasoningEffort::Low,
        Tier::Main => main,
        Tier::Strong => ReasoningEffort::High,
    }
}

/// `context_tokens` dépasse-t-il 80 % de `window` ?
const fn over_80_percent(context_tokens: u64, window: u64) -> bool {
    context_tokens.saturating_mul(100) > window.saturating_mul(80)
}

/// Choisit le palier et le modèle (§6.4). `window_of` rend la fenêtre déclarée d'un modèle
/// (`[llm.providers.<id>.models] context_tokens`), `None` = [`DEFAULT_CONTEXT_TOKENS`].
#[must_use]
pub fn route(input: &RouteInput<'_>, window_of: &dyn Fn(&str) -> Option<u64>) -> Route {
    let window = |tier: Tier| window_of(input.models.model(tier)).unwrap_or(DEFAULT_CONTEXT_TOKENS);
    let mut tier = requested_tier(input.usage, input.profile, input.difficulty);
    // Contexte trop grand pour le palier : palier supérieur dont la fenêtre suffit, sinon compactage (même palier).
    let mut needs_compaction = false;
    if over_80_percent(input.context_tokens, window(tier)) {
        let mut up = tier.above();
        let mut found = None;
        while let Some(t) = up {
            if !over_80_percent(input.context_tokens, window(t)) {
                found = Some(t);
                break;
            }
            up = t.above();
        }
        match found {
            Some(t) => tier = t,
            None => needs_compaction = true,
        }
    }
    // Plafond du palier le plus cher atteint : `main`, sans erreur.
    if tier == Tier::Strong && input.strong_tokens_left == 0 {
        tier = Tier::Main;
        // La fenêtre de `main` peut ne pas suffire : le compactage est alors nécessaire avant l'appel.
        needs_compaction |= over_80_percent(input.context_tokens, window(Tier::Main));
    }
    Route {
        tier,
        model: input.models.model(tier).to_owned(),
        effort: effort_of(tier, input.main_effort),
        needs_compaction,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn effort(s: &str) -> ReasoningEffort {
        match s {
            "low" => ReasoningEffort::Low,
            "high" => ReasoningEffort::High,
            _ => ReasoningEffort::Medium,
        }
    }

    fn effort_name(e: ReasoningEffort) -> &'static str {
        match e {
            ReasoningEffort::Low => "low",
            ReasoningEffort::Medium => "medium",
            ReasoningEffort::High => "high",
        }
    }

    /// Vecteurs `docs/plan/vectors/model-routing.json` : mêmes cas rejoués côté TypeScript.
    #[test]
    fn vecteurs_de_routage() {
        let v: Value =
            serde_json::from_str(include_str!("../../../docs/plan/vectors/model-routing.json")).expect("vecteurs");
        let cases = v["cases"].as_array().expect("cases");
        assert!(cases.len() >= 20, "table du §6.4 couverte");
        for c in cases {
            let name = c["name"].as_str().unwrap_or("?");
            let i = &c["input"];
            let models = TierModels {
                light: i["models"]["light"].as_str().unwrap().into(),
                main: i["models"]["main"].as_str().unwrap().into(),
                strong: i["models"]["strong"].as_str().unwrap().into(),
            };
            let windows = i["windows"].as_object().cloned().unwrap_or_default();
            let usage = match i["usage"].as_str().unwrap() {
                "turn" => Usage::Turn,
                "child" => Usage::Child,
                "compaction" => Usage::Compaction,
                "title" => Usage::Title,
                other => panic!("{name} : usage {other}"),
            };
            let profile = match i["profile"].as_str() {
                Some("analyst") => Some(Profile::Analyst),
                Some("synco") => Some(Profile::Synco),
                Some("web") => Some(Profile::Web),
                _ => None,
            };
            let input = RouteInput {
                usage,
                profile,
                difficulty: Difficulty::parse(i["difficulty"].as_str()),
                context_tokens: i["contextTokens"].as_u64().unwrap_or(0),
                strong_tokens_left: i["strongTokensLeft"].as_u64().unwrap_or(100_000),
                models: &models,
                main_effort: effort(i["mainEffort"].as_str().unwrap_or("medium")),
            };
            let r = route(&input, &|m| windows.get(m).and_then(Value::as_u64));
            let want = &c["expect"];
            assert_eq!(r.tier.as_str(), want["tier"].as_str().unwrap(), "{name} : palier");
            assert_eq!(r.model, want["model"].as_str().unwrap(), "{name} : modèle");
            assert_eq!(effort_name(r.effort), want["effort"].as_str().unwrap(), "{name} : effort");
            assert_eq!(r.needs_compaction, want["needsCompaction"].as_bool().unwrap_or(false), "{name} : compactage");
        }
    }

    fn models() -> TierModels {
        TierModels { light: "l".into(), main: "m".into(), strong: "s".into() }
    }

    fn base(models: &TierModels) -> RouteInput<'_> {
        RouteInput {
            usage: Usage::Child,
            profile: Some(Profile::Analyst),
            difficulty: Difficulty::Medium,
            context_tokens: 0,
            strong_tokens_left: 100_000,
            models,
            main_effort: ReasoningEffort::Medium,
        }
    }

    /// Déterminisme : même entrée, même sortie, mille fois.
    #[test]
    fn routeur_deterministe() {
        let m = models();
        let first = route(&RouteInput { difficulty: Difficulty::High, ..base(&m) }, &|_| None);
        for _ in 0..1000 {
            assert_eq!(route(&RouteInput { difficulty: Difficulty::High, ..base(&m) }, &|_| None), first);
        }
    }

    /// Le routeur ne rend jamais un modèle hors des trois de la liste, quelle que soit l'entrée.
    #[test]
    fn jamais_hors_liste() {
        let m = models();
        let listed = [m.light.as_str(), m.main.as_str(), m.strong.as_str()];
        for usage in [Usage::Turn, Usage::Child, Usage::Compaction, Usage::Title] {
            for profile in [None, Some(Profile::Analyst), Some(Profile::Synco), Some(Profile::Web)] {
                for difficulty in [Difficulty::Low, Difficulty::Medium, Difficulty::High] {
                    for ctx in [0, 25_000, 1_000_000, u64::MAX] {
                        for left in [0, 1, 100_000] {
                            let r = route(
                                &RouteInput {
                                    usage,
                                    profile,
                                    difficulty,
                                    context_tokens: ctx,
                                    strong_tokens_left: left,
                                    ..base(&m)
                                },
                                &|_| None,
                            );
                            assert!(listed.contains(&r.model.as_str()), "{r:?}");
                        }
                    }
                }
            }
        }
    }

    /// Plafond `strong` atteint → `main` (pas d'erreur) ; échoue sans le test du plafond.
    #[test]
    fn plafond_strong_atteint_main() {
        let m = models();
        let r = route(&RouteInput { difficulty: Difficulty::High, strong_tokens_left: 0, ..base(&m) }, &|_| None);
        assert_eq!((r.tier, r.model.as_str(), r.effort), (Tier::Main, "m", ReasoningEffort::Medium));
    }

    /// Le tour de l'agent principal est toujours `main` (PC141), quelle que soit la difficulté ; ancienne politique :
    /// un seul modèle partout.
    #[test]
    fn tour_principal_main_et_ancienne_politique() {
        let m = models();
        for difficulty in [Difficulty::Low, Difficulty::Medium, Difficulty::High] {
            let r = route(&RouteInput { usage: Usage::Turn, profile: None, difficulty, ..base(&m) }, &|_| None);
            assert_eq!(r.tier, Tier::Main);
        }
        let one = TierModels::single("seul");
        for usage in [Usage::Turn, Usage::Child, Usage::Compaction, Usage::Title] {
            for difficulty in [Difficulty::Low, Difficulty::High] {
                assert_eq!(route(&RouteInput { usage, difficulty, ..base(&one) }, &|_| None).model, "seul");
            }
        }
    }

    #[test]
    fn difficulte_inconnue_vaut_medium() {
        assert_eq!(Difficulty::parse(None), Difficulty::Medium);
        assert_eq!(Difficulty::parse(Some("extreme")), Difficulty::Medium);
        assert_eq!(Tier::parse("strong"), Some(Tier::Strong));
        assert_eq!(Tier::parse("gpt-5"), None);
    }
}
