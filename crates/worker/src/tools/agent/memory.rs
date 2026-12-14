//! `propose_memory` (docs/plan/15 §4.4, PC134) : contrôle **pur** des arguments d'une proposition de souvenir.
//! L'outil n'écrit rien : son résultat est `{ "status": "proposed" }` et seule la carte « Retenir » de l'app, sur un
//! clic de l'utilisateur, enregistre le souvenir (chiffré sous `MK`, sur l'appareil). Même validation que
//! `synco_api/src/services/ai/tools/agent.ts` (texte de 1 à 500 caractères, catégorie de la liste, aucun autre champ).

use serde_json::Value;

/// Nom de l'outil.
pub const PROPOSE_MEMORY: &str = "propose_memory";
/// Longueur maximale du texte (caractères).
pub const MAX_TEXT: usize = 500;
/// Catégories admises.
pub const CATEGORIES: [&str; 3] = ["preference", "context", "fact"];
/// Code d'erreur de forme.
pub const INVALID: &str = "invalid_arguments";

/// Valide les arguments donnés par le modèle.
///
/// # Errors
/// [`INVALID`] pour un texte absent, vide ou trop long, une catégorie inconnue ou un champ de plus.
pub fn validate(args: &Value) -> Result<(), &'static str> {
    let o = args.as_object().ok_or(INVALID)?;
    if o.keys().any(|k| k != "text" && k != "category") {
        return Err(INVALID);
    }
    let text = o.get("text").and_then(Value::as_str).ok_or(INVALID)?;
    let n = text.chars().count();
    if n == 0 || n > MAX_TEXT {
        return Err(INVALID);
    }
    match o.get("category") {
        None => Ok(()),
        Some(c) if c.as_str().is_some_and(|c| CATEGORIES.contains(&c)) => Ok(()),
        Some(_) => Err(INVALID),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn arguments_valides_et_invalides() {
        assert_eq!(validate(&json!({ "text": "Préfère le vendredi", "category": "preference" })), Ok(()));
        assert_eq!(validate(&json!({ "text": "x".repeat(500) })), Ok(()));
        for bad in [
            json!({}),
            json!({ "text": "" }),
            json!({ "text": "x".repeat(501) }),
            json!({ "text": "a", "category": "secret" }),
            json!({ "text": "a", "expiresAt": 1 }),
            json!({ "text": 3 }),
            json!("texte"),
        ] {
            assert_eq!(validate(&bad), Err(INVALID), "{bad}");
        }
    }
}
