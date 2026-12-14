//! Prompt système de l'agent (15 §5.2) : assemblage local des blocs de `assets/prompt-blocks.json`, copie
//! versionnée de la source unique `synco_api/src/ai/prompt/blocks.ts` (générée par `bun run ai:prompt`, jamais
//! éditée ici ; le runtime ne reçoit jamais son prompt du serveur à l'exécution). Mêmes conditions et même ordre
//! que l'API et l'app : le rejeu de `docs/plan/vectors/prompt-cases.json` le vérifie (tests ci-dessous).
//!
//! Les données dynamiques (souvenirs, fiches de ressources, extraits de MP, outils chargés à la demande)
//! suivent les blocs et restent hors de l'empreinte : elles ne sont pas ajoutées ici.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

use runtime_protocol::pipe::{PlanMode, ReasoningEffort};

/// Copie du fichier généré (JCS) ; son empreinte SHA-256 est celle de `prompt-cases.json` (`blocksSha256`).
const BLOCKS_JSON: &str = include_str!("../assets/prompt-blocks.json");

/// Rôle de l'agent qui reçoit le prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Agent principal de la conversation.
    Parent,
    /// Sous-agent (régime `runtime` seulement).
    Child,
}

/// Régime d'exécution de la conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Regime {
    /// Moteur du navigateur.
    Client,
    /// Appel par le serveur.
    Server,
    /// Runtime de l'organisation.
    Runtime,
}

/// Format d'appel des outils (`Text` : régime `client` seulement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolFormat {
    /// Appel natif du fournisseur.
    Native,
    /// Balises `<tool_call>` dans le texte.
    Text,
}

/// Profil d'un sous-agent (15 §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Outils Synco du parent.
    Synco,
    /// Recherche web.
    Web,
    /// Analyse d'un texte fourni.
    Analyst,
}

/// Entrée de l'assemblage (champs `inputFields` de `prompt-cases.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptInput {
    /// Parent ou enfant.
    pub role: Role,
    /// Régime d'exécution.
    pub regime: Regime,
    /// Format d'appel des outils.
    pub tool_format: ToolFormat,
    /// Mandat vérifié (parent `runtime` seulement), sinon `None`.
    pub mode: Option<PlanMode>,
    /// Effort de raisonnement (enfant : celui du palier, 15 §6.5).
    pub effort: ReasoningEffort,
    /// Profil (enfant seulement), sinon `None`.
    pub profile: Option<Profile>,
    /// Des outils sont chargés à la demande.
    pub has_deferred_tools: bool,
    /// Sous-agents permis (parent `runtime` seulement).
    pub subagents_allowed: bool,
    /// Nombre de ressources épinglées.
    pub resources: usize,
    /// Nombre d'extraits de MP.
    pub dm_excerpts: usize,
    /// Nombre de souvenirs injectés.
    pub memories_injected: usize,
    /// `propose_memory` est offert (politique `agent_memory` ouverte et interrupteur du compte allumé) : le bloc
    /// `memory` l'accompagne même sans souvenir encore.
    pub memory_offered: bool,
}

/// Échec d'assemblage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptError {
    /// `prompt_case_invalid` : combinaison d'entrée interdite.
    Invalid(&'static str),
    /// Le fichier de blocs embarqué est illisible ou incomplet (ne peut arriver : testé).
    Blocks(String),
}

impl fmt::Display for PromptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(why) => write!(f, "prompt_case_invalid : {why}"),
            Self::Blocks(why) => write!(f, "blocs de prompt illisibles : {why}"),
        }
    }
}

impl std::error::Error for PromptError {}

struct Blocks {
    joiner: String,
    order: Vec<String>,
    texts: BTreeMap<String, String>,
}

fn parse_blocks() -> Result<Blocks, PromptError> {
    let bad = |why: &str| PromptError::Blocks(why.to_owned());
    let value: serde_json::Value = serde_json::from_str(BLOCKS_JSON).map_err(|e| PromptError::Blocks(e.to_string()))?;
    let joiner = value.get("joiner").and_then(|v| v.as_str()).ok_or_else(|| bad("joiner"))?.to_owned();
    let order = value
        .get("blockOrder")
        .and_then(|v| v.as_array())
        .ok_or_else(|| bad("blockOrder"))?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(|| bad("blockOrder")))
        .collect::<Result<Vec<_>, _>>()?;
    let texts = value
        .get("blocks")
        .and_then(|v| v.as_object())
        .ok_or_else(|| bad("blocks"))?
        .iter()
        .map(|(k, v)| v.as_str().map(|t| (k.clone(), t.to_owned())).ok_or_else(|| bad("blocks")))
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    if order.iter().any(|n| !texts.contains_key(n)) {
        return Err(bad("bloc de blockOrder sans texte"));
    }
    Ok(Blocks { joiner, order, texts })
}

fn blocks() -> Result<&'static Blocks, PromptError> {
    static CELL: OnceLock<Result<Blocks, PromptError>> = OnceLock::new();
    CELL.get_or_init(parse_blocks).as_ref().map_err(Clone::clone)
}

fn validate(i: &PromptInput) -> Result<(), PromptError> {
    if i.tool_format == ToolFormat::Text && i.regime != Regime::Client {
        return Err(PromptError::Invalid("format texte hors régime client"));
    }
    match i.role {
        Role::Child => {
            if i.regime != Regime::Runtime {
                return Err(PromptError::Invalid("enfant hors régime runtime"));
            }
            if i.profile.is_none() {
                return Err(PromptError::Invalid("enfant sans profil"));
            }
            if i.mode.is_some() || i.subagents_allowed {
                return Err(PromptError::Invalid("mode ou sous-agents sur un enfant"));
            }
        }
        Role::Parent => {
            if i.profile.is_some() {
                return Err(PromptError::Invalid("profil sur un parent"));
            }
            if i.regime == Regime::Runtime {
                if i.mode.is_none() {
                    return Err(PromptError::Invalid("parent runtime sans mandat"));
                }
            } else if i.mode.is_some() {
                return Err(PromptError::Invalid("mandat hors régime runtime"));
            } else if i.subagents_allowed {
                return Err(PromptError::Invalid("sous-agents hors régime runtime"));
            }
        }
    }
    Ok(())
}

/// Noms des blocs retenus, dans l'ordre d'assemblage (conditions de 15 §5.2).
///
/// # Errors
/// [`PromptError::Invalid`] pour une combinaison interdite.
pub fn select_blocks(i: &PromptInput) -> Result<Vec<String>, PromptError> {
    validate(i)?;
    let b = blocks()?;
    let mut on: Vec<&str> =
        vec!["identity", if i.tool_format == ToolFormat::Text { "tools_text" } else { "tools_native" }, "untrusted"];
    if i.role == Role::Child {
        if i.has_deferred_tools {
            on.push("find_tools");
        }
        on.push(match i.profile {
            Some(Profile::Web) => "subagent_web",
            Some(Profile::Analyst) => "subagent_analyst",
            _ => "subagent_synco",
        });
    } else {
        on.extend(["confidentiality", "ask_question"]);
        if i.has_deferred_tools {
            on.push("find_tools");
        }
        on.push("steps");
        if i.regime == Regime::Runtime {
            on.push(if i.mode == Some(PlanMode::Auto) { "autonomous_mode" } else { "plan_mode" });
            on.push("background");
            if i.subagents_allowed {
                on.push("subagents");
            }
        }
        on.extend(["org_config", "references"]);
        if i.resources > 0 {
            on.push("resources");
        }
        if i.dm_excerpts > 0 {
            on.push("dm_excerpt");
        }
        if i.memory_offered || i.memories_injected > 0 {
            on.push("memory");
        }
    }
    match i.effort {
        ReasoningEffort::Low => on.push("effort_low"),
        ReasoningEffort::Medium => {}
        ReasoningEffort::High => on.push("effort_high"),
    }
    Ok(b.order.iter().filter(|n| on.contains(&n.as_str())).cloned().collect())
}

/// Texte assemblé : blocs retenus joints par le séparateur du fichier, sans données dynamiques.
///
/// # Errors
/// [`PromptError::Invalid`] pour une combinaison interdite.
pub fn assemble(i: &PromptInput) -> Result<String, PromptError> {
    assemble_without(i, &[])
}

/// [`assemble`] sans les blocs de `skip` : le bloc d'un outil ou d'un mode que la conversation n'offre pas ne doit
/// pas être injecté (il promettrait au modèle ce que le worker lui refuse). Les conditions de 15 §5.2 restent celles
/// de [`select_blocks`] ; seul l'appelant, qui sait ce qui est offert, retire un bloc de plus (`steps` sans
/// `update_steps`, `plan_mode` sans plan d'action).
///
/// # Errors
/// [`PromptError::Invalid`] pour une combinaison interdite.
pub fn assemble_without(i: &PromptInput, skip: &[&str]) -> Result<String, PromptError> {
    let b = blocks()?;
    let texts: Vec<&str> = select_blocks(i)?
        .iter()
        .filter(|n| !skip.contains(&n.as_str()))
        .filter_map(|n| b.texts.get(n).map(String::as_str))
        .collect();
    Ok(texts.join(&b.joiner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use synco_e2ee::encoding::hex;
    use synco_e2ee::primitives::sha256;

    fn sha_hex(text: &str) -> String {
        hex(&sha256(text.as_bytes()))
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../docs/plan/vectors/prompt-cases.json")).unwrap()
    }

    fn parse_input(v: &Value) -> Result<PromptInput, String> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        let n = |k: &str| usize::try_from(v.get(k).and_then(Value::as_u64).unwrap()).unwrap();
        let b = |k: &str| v.get(k).and_then(Value::as_bool).unwrap();
        Ok(PromptInput {
            role: if s("role").as_deref() == Some("child") { Role::Child } else { Role::Parent },
            regime: match s("regime").as_deref() {
                Some("client") => Regime::Client,
                Some("server") => Regime::Server,
                _ => Regime::Runtime,
            },
            tool_format: if s("toolFormat").as_deref() == Some("text") { ToolFormat::Text } else { ToolFormat::Native },
            mode: match s("mode").as_deref() {
                Some("plan") => Some(PlanMode::Plan),
                Some("auto") => Some(PlanMode::Auto),
                _ => None,
            },
            effort: match s("effort").as_deref() {
                Some("low") => ReasoningEffort::Low,
                Some("medium") => ReasoningEffort::Medium,
                Some("high") => ReasoningEffort::High,
                _ => return Err("effort inconnu".to_owned()),
            },
            profile: match s("profile").as_deref() {
                Some("synco") => Some(Profile::Synco),
                Some("web") => Some(Profile::Web),
                Some("analyst") => Some(Profile::Analyst),
                Some(other) => return Err(format!("profil {other}")),
                None => None,
            },
            has_deferred_tools: b("hasDeferredTools"),
            subagents_allowed: b("subagentsAllowed"),
            resources: n("resources"),
            dm_excerpts: n("dmExcerpts"),
            memories_injected: n("memoriesInjected"),
            memory_offered: v.get("memoryOffered").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    #[test]
    fn la_copie_embarquee_a_l_empreinte_du_vecteur() {
        assert_eq!(sha_hex(BLOCKS_JSON), vectors()["blocksSha256"].as_str().unwrap());
    }

    #[test]
    fn vingt_deux_blocs_dans_l_ordre_du_vecteur() {
        let order: Vec<String> =
            vectors()["blockOrder"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect();
        assert_eq!(order.len(), 22);
        assert_eq!(blocks().unwrap().order, order);
        assert_eq!(blocks().unwrap().joiner, vectors()["joiner"].as_str().unwrap());
    }

    #[test]
    fn rejeu_de_prompt_cases() {
        let v = vectors();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 20);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let input = parse_input(&c["input"]);
            if c["expect"] == "ok" {
                let input = input.unwrap_or_else(|e| panic!("{name} : {e}"));
                let expected: Vec<String> =
                    c["expectBlocks"].as_array().unwrap().iter().map(|b| b.as_str().unwrap().to_owned()).collect();
                assert_eq!(select_blocks(&input).unwrap(), expected, "{name}");
                assert_eq!(sha_hex(&assemble(&input).unwrap()), c["expectSha256"].as_str().unwrap(), "{name}");
            } else {
                // Un effort ou un profil inconnu est refusé dès la lecture de l'entrée (types fermés).
                if let Ok(input) = input {
                    assert!(matches!(assemble(&input), Err(PromptError::Invalid(_))), "{name}");
                }
            }
        }
    }

    #[test]
    fn le_prompt_de_l_agent_ne_promet_plus_de_donnees_locales() {
        for effort in [ReasoningEffort::Low, ReasoningEffort::Medium, ReasoningEffort::High] {
            let p = assemble(&PromptInput {
                role: Role::Parent,
                regime: Regime::Runtime,
                tool_format: ToolFormat::Native,
                mode: Some(PlanMode::Plan),
                effort,
                profile: None,
                has_deferred_tools: false,
                subagents_allowed: false,
                resources: 0,
                dm_excerpts: 0,
                memories_injected: 0,
                memory_offered: false,
            })
            .unwrap();
            assert!(p.contains("[CONFIDENTIALITE]") && p.contains("[MODE PLAN]"));
            assert!(!p.contains("100%") && !p.contains("NE REFUSE JAMAIS"));
        }
    }
}
