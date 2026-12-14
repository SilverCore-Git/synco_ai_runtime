//! `request_model_access` (docs/plan/15 §6.6, PC140, PC151) : outil **interactif interne** par lequel le parent
//! demande à l'utilisateur d'autoriser une sous-tâche sur un autre fournisseur ou modèle. Même mécanique que
//! `ask_question` (`awaiting_user`, 08 §1), après la fin des autres enfants du parent (08 §5.1 règle 3).
//!
//! Ce module ne contient que la **logique pure** (validation des candidats, carte, réponse, choix d'un accord) ;
//! la boucle d'agent y branche l'attente et les routes de l'API. Invariants :
//!
//! - candidats permis : fournisseur activé par l'org **et** configuré dans le runtime, modèle dans la liste de
//!   l'admin (`modelId`, `lightModelId`, `strongModelId`) ; jamais un fournisseur personnel (PC143), jamais un nom
//!   libre : refus immédiat `model_not_allowed`, **sans carte** ;
//! - le runtime **ne crée jamais** un accord : l'appareil l'écrit par la route utilisateur
//!   (`POST /api/orgs/:orgId/ai/sessions/:sessionId/model-grants`) puis dépose la réponse ; le runtime ne fait
//!   que **lire** (`GET …/model-grants`) et consommer un `once` (`POST …/model-grants/:id/consume`) ;
//! - un accord ne sert que pour **exactement** `(fournisseur, modèle)` ([`find_grant`]) ;
//! - le mode autonome ne dispense pas de la carte (§6.6.5) : rien ici n'en tient compte.

use serde_json::{Value, json};

/// Nom de l'outil interactif.
pub const REQUEST_MODEL_ACCESS: &str = "request_model_access";

/// Titre de sous-tâche affiché sur la carte, borné.
pub const MAX_TITLE_CHARS: usize = 120;

/// Portée d'un accord (07 §14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantScope {
    /// Une seule sous-tâche : consommé par l'API à la lecture qui le sert.
    Once,
    /// Toute la conversation.
    Conversation,
    /// Jusqu'à révocation (PC151) : lié à un fournisseur et un modèle, par utilisateur et par org.
    Always,
}

impl GrantScope {
    /// Valeur de l'API.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Conversation => "conversation",
            Self::Always => "always",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "once" => Some(Self::Once),
            "conversation" => Some(Self::Conversation),
            "always" => Some(Self::Always),
            _ => None,
        }
    }
}

/// Fournisseur candidat : activé par l'org, configuré dans le runtime, avec la liste de l'admin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Identifiant (`openai`, `mistral`…), jamais `personal:<id>`.
    pub provider: String,
    /// Modèles `{ main, light, strong }` de la liste de l'admin.
    pub models: Vec<String>,
}

/// Demande validée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelAccessRequest {
    /// Fournisseur demandé.
    pub provider: String,
    /// Modèle demandé.
    pub model_id: String,
    /// Titre de la sous-tâche (affiché dans la carte).
    pub title: String,
}

/// Refus immédiat, sans carte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    /// Arguments mal formés.
    Invalid,
    /// Fournisseur ou modèle hors de la liste (`model_not_allowed`).
    ModelNotAllowed,
}

impl RequestError {
    /// Code du résultat d'outil.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Invalid => "invalid_arguments",
            Self::ModelNotAllowed => "model_not_allowed",
        }
    }
}

/// Valide les arguments `{ provider, modelId, title }` contre les candidats.
///
/// # Errors
/// [`RequestError::Invalid`] (arguments absents ou non textuels, titre vide), [`RequestError::ModelNotAllowed`]
/// (fournisseur personnel, fournisseur ou modèle hors des candidats).
pub fn validate_request(args: &Value, candidates: &[Candidate]) -> Result<ModelAccessRequest, RequestError> {
    // `provider` et `modelId` : comparés tels quels (aucune normalisation : un nom libre ne passe jamais) ; le titre est rogné.
    let raw = |k: &str| args.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
    let (Some(provider), Some(model_id), Some(title)) =
        (raw("provider"), raw("modelId"), raw("title").map(str::trim).filter(|s| !s.is_empty()))
    else {
        return Err(RequestError::Invalid);
    };
    if provider.starts_with("personal:") {
        return Err(RequestError::ModelNotAllowed);
    }
    let listed = candidates.iter().any(|c| c.provider == provider && c.models.iter().any(|m| m == model_id));
    if !listed {
        return Err(RequestError::ModelNotAllowed);
    }
    Ok(ModelAccessRequest {
        provider: provider.to_owned(),
        model_id: model_id.to_owned(),
        title: title.chars().take(MAX_TITLE_CHARS).collect(),
    })
}

/// Carte envoyée à l'appareil (`awaiting_user`) : le texte exact est celui de 15 §6.6.3, rendu par l'app.
#[must_use]
pub fn card(req: &ModelAccessRequest) -> Value {
    json!({
        "type": "model_access",
        "provider": req.provider,
        "modelId": req.model_id,
        "title": req.title,
        "choices": ["once", "conversation", "always", "refuse"],
    })
}

/// Décision de l'utilisateur lue dans la réponse de la carte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Autorisé avec cette portée (l'appareil a écrit l'accord).
    Allow(GrantScope),
    /// Refusé : repli sur le fournisseur de la conversation (`modelFallback: "refused"`).
    Refuse,
}

/// Lit `{ "choice": "once" | "conversation" | "always" | "refuse" }`. Toute autre valeur est un **refus** (jamais
/// une autorisation par défaut).
#[must_use]
pub fn parse_answer(answer: &Value) -> Decision {
    answer.get("choice").and_then(Value::as_str).and_then(GrantScope::parse).map_or(Decision::Refuse, Decision::Allow)
}

/// Accord lu dans `GET …/model-grants`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Identifiant (pour `consume`).
    pub id: String,
    /// Fournisseur.
    pub provider: String,
    /// Modèle.
    pub model_id: String,
    /// Portée.
    pub scope: GrantScope,
}

/// Lit `{ "grants": [{ id, provider, modelId, scope }] }` ; les entrées mal formées sont ignorées.
#[must_use]
pub fn parse_grants(v: &Value) -> Vec<Grant> {
    v.get("grants")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|g| {
                    Some(Grant {
                        id: g.get("id")?.as_str()?.to_owned(),
                        provider: g.get("provider")?.as_str()?.to_owned(),
                        model_id: g.get("modelId")?.as_str()?.to_owned(),
                        scope: GrantScope::parse(g.get("scope")?.as_str()?)?,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Accord qui couvre **exactement** `(provider, model_id)` : jamais un autre fournisseur ni un autre modèle du même
/// fournisseur (PC151). On préfère une portée qui ne se consomme pas (`always`, `conversation`) à `once`.
#[must_use]
pub fn find_grant<'a>(grants: &'a [Grant], provider: &str, model_id: &str) -> Option<&'a Grant> {
    let exact = || grants.iter().filter(|g| g.provider == provider && g.model_id == model_id);
    exact().find(|g| g.scope != GrantScope::Once).or_else(|| exact().next())
}

/// Chemin (relatif à `/api/runtime/v1`) de la lecture des accords d'une conversation (04 §4, S+A).
#[must_use]
pub fn grants_path(session_id: &str) -> String {
    format!("/conversations/{session_id}/model-grants")
}

/// Chemin de la consommation d'un accord `once`.
#[must_use]
pub fn consume_path(session_id: &str, grant_id: &str) -> String {
    format!("/conversations/{session_id}/model-grants/{grant_id}/consume")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidates() -> Vec<Candidate> {
        vec![
            Candidate { provider: "openai".into(), models: vec!["gpt-main".into(), "gpt-mini".into()] },
            Candidate { provider: "mistral".into(), models: vec!["mistral-big".into()] },
        ]
    }

    fn args(provider: &str, model: &str) -> Value {
        json!({ "provider": provider, "modelId": model, "title": "Résumer les salons" })
    }

    #[test]
    fn candidat_dans_la_liste_valide() {
        let r = validate_request(&args("mistral", "mistral-big"), &candidates()).unwrap();
        assert_eq!((r.provider.as_str(), r.model_id.as_str()), ("mistral", "mistral-big"));
        assert_eq!(card(&r)["choices"], json!(["once", "conversation", "always", "refuse"]));
    }

    /// Refus immédiat `model_not_allowed`, sans carte : fournisseur ou modèle hors liste, nom libre, fournisseur
    /// personnel (PC143) ; échoue sans le contrôle des candidats.
    #[test]
    fn hors_liste_refuse_sans_carte() {
        for (p, m) in [
            ("mistral", "mistral-small"),
            ("openai", "mistral-big"),
            ("gemini", "gemini-pro"),
            ("personal:abc", "gpt-main"),
            ("openai", "gpt-main "),
            ("OPENAI", "gpt-main"),
        ] {
            assert_eq!(validate_request(&args(p, m), &candidates()), Err(RequestError::ModelNotAllowed), "{p}/{m}");
        }
        assert_eq!(validate_request(&args("openai", "gpt-main"), &[]), Err(RequestError::ModelNotAllowed));
        assert_eq!(RequestError::ModelNotAllowed.code(), "model_not_allowed");
    }

    #[test]
    fn arguments_mal_formes() {
        for a in [
            json!({}),
            json!({ "provider": "openai" }),
            json!({ "provider": 1, "modelId": "m", "title": "t" }),
            json!({ "provider": "openai", "modelId": "gpt-main", "title": "  " }),
        ] {
            assert_eq!(validate_request(&a, &candidates()), Err(RequestError::Invalid), "{a}");
        }
    }

    #[test]
    fn titre_borne() {
        let a = json!({ "provider": "openai", "modelId": "gpt-main", "title": "é".repeat(500) });
        assert_eq!(validate_request(&a, &candidates()).unwrap().title.chars().count(), MAX_TITLE_CHARS);
    }

    #[test]
    fn reponse_inconnue_vaut_refus() {
        assert_eq!(parse_answer(&json!({ "choice": "always" })), Decision::Allow(GrantScope::Always));
        assert_eq!(parse_answer(&json!({ "choice": "once" })), Decision::Allow(GrantScope::Once));
        assert_eq!(parse_answer(&json!({ "choice": "refuse" })), Decision::Refuse);
        for bad in [json!({}), json!({ "choice": "yes" }), json!({ "choice": 1 }), json!("always"), Value::Null] {
            assert_eq!(parse_answer(&bad), Decision::Refuse, "{bad}");
        }
    }

    fn grants() -> Vec<Grant> {
        parse_grants(&json!({ "grants": [
            { "id": "g1", "provider": "mistral", "modelId": "mistral-big", "scope": "once" },
            { "id": "g2", "provider": "openai", "modelId": "gpt-main", "scope": "always" },
            { "id": "g3", "provider": "mistral", "modelId": "mistral-big", "scope": "always" },
            { "id": "mal-forme", "provider": "x" },
            { "id": "g4", "provider": "openai", "modelId": "gpt-mini", "scope": "inconnue" },
        ] }))
    }

    /// Un accord ne couvre que son fournisseur ET son modèle (PC151) ; échoue sans la comparaison exacte.
    #[test]
    fn accord_exact_seulement() {
        let g = grants();
        assert_eq!(g.len(), 3, "entrées mal formées ou de portée inconnue ignorées");
        assert_eq!(find_grant(&g, "openai", "gpt-main").map(|x| x.id.as_str()), Some("g2"));
        assert!(find_grant(&g, "openai", "gpt-mini").is_none(), "autre modèle du même fournisseur");
        assert!(find_grant(&g, "gemini", "gpt-main").is_none(), "autre fournisseur, même nom de modèle");
        assert!(find_grant(&g, "mistral", "mistral-small").is_none());
    }

    #[test]
    fn prefere_un_accord_qui_ne_se_consomme_pas() {
        let g = grants();
        assert_eq!(
            find_grant(&g, "mistral", "mistral-big").map(|x| (x.id.as_str(), x.scope)),
            Some(("g3", GrantScope::Always))
        );
        let only_once = parse_grants(
            &json!({ "grants": [{ "id": "g1", "provider": "mistral", "modelId": "mistral-big", "scope": "once" }] }),
        );
        assert_eq!(find_grant(&only_once, "mistral", "mistral-big").map(|x| x.scope), Some(GrantScope::Once));
    }

    #[test]
    fn chemins_du_canal() {
        assert_eq!(grants_path("s1"), "/conversations/s1/model-grants");
        assert_eq!(consume_path("s1", "g1"), "/conversations/s1/model-grants/g1/consume");
    }
}
