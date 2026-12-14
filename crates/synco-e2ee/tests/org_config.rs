//! Vecteurs de la configuration de l'org par la conversation (L17-conf, 12 §4.2 bis, 15 §13) rejoués sans
//! modification : `docs/plan/vectors/org-config-kinds.json` (validation, exécutant) et
//! `secret-paste-cases.json` (détection des clés, mêmes règles que `secretPasteGuard.ts` de l'app).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests : un vecteur illisible doit échouer bruyamment"
)]

use serde_json::{Value, json};
use synco_e2ee::delegation::MandateMode;
use synco_e2ee::plan::config::{self, looks_like_secret};
use synco_e2ee::plan::{self, ActionKind, Executor, ExecutorFacts, PlanContext, ToolManifest};

fn load(name: &str) -> Value {
    let path = format!("{}/../../docs/plan/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn plan_of(v: &Value, actions: &Value) -> Value {
    let ids = &v["ids"];
    json!({ "v": 1, "planId": ids["planId"], "sessionId": ids["sessionId"], "toolCallId": ids["toolCallId"],
        "createdAt": ids["createdAt"], "expiresAt": ids["expiresAt"], "summary": "Réglages.", "actions": actions })
}

fn facts(case: &Value, tool: &str) -> ExecutorFacts {
    let tools: Vec<String> = match case.get("tools").and_then(Value::as_array) {
        Some(list) => list.iter().map(|t| t.as_str().unwrap().to_owned()).collect(),
        None => vec![tool.to_owned()],
    };
    ExecutorFacts { available_tools: tools.into_iter().collect(), ..ExecutorFacts::default() }
}

#[test]
fn validation_des_kinds_de_configuration() {
    let v = load("org-config-kinds.json");
    assert_eq!(v["configTool"], config::CONFIG_TOOL);
    let manifest = ToolManifest::from_json(&Value::Array(Vec::new()));
    let session = v["ids"]["sessionId"].as_str().unwrap();
    for c in v["validationCases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let f = facts(c, config::CONFIG_TOOL);
        let plan = plan_of(&v, &c["actions"]);
        // Les deux modes : un réglage n'est JAMAIS exécuté par le runtime, même en mode autonome (PC149).
        for mode in [MandateMode::Plan, MandateMode::Auto] {
            let ctx = PlanContext {
                session_id: session,
                max_lifetime_secs: 604_800,
                manifest: &manifest,
                mode,
                create_thread_ask: true,
                facts: &f,
            };
            let got = plan::validate_plan(&plan, &ctx);
            match c["expect"].as_str().unwrap() {
                "ok" => {
                    let graph = got.unwrap_or_else(|e| panic!("{name} : {e:?}"));
                    assert!(
                        graph.actions().iter().all(|a| a.executor == Executor::Device),
                        "{name} : exécutant appareil en mode {mode:?}"
                    );
                }
                _ => assert_eq!(got.err().map(plan::PlanInvalid::detail), c["detail"].as_str(), "{name} ({mode:?})"),
            }
        }
    }
}

#[test]
fn chaque_kind_de_configuration_est_lie_a_l_outil_et_sans_export_sauf_upsert() {
    let kinds = [
        "org.settings.update",
        "org.modules.update",
        "org.ai.config.update",
        "org.ai.policy.update",
        "org.ai.key.set",
        "org.ai.personal_provider.block",
        "personal_provider.upsert",
        "personal_provider.delete",
        "personal_provider.key.set",
        "ai.self.opt_in",
    ];
    let empty = serde_json::Map::new();
    for k in kinds {
        let kind = ActionKind::parse(k).unwrap();
        assert!(kind.is_config(), "{k}");
        assert_eq!(kind.as_str(), k);
        assert_eq!(kind.tool(&empty, None), Some(config::CONFIG_TOOL), "{k}");
        assert!(!kind.is_targeted(), "{k} : jamais d'exécutant conditionnel");
        let exports: &[&str] = if k == "personal_provider.upsert" { &["id"] } else { &[] };
        assert_eq!(kind.exports(), exports, "{k}");
    }
    assert!(!ActionKind::MessageSend.is_config());
}

#[test]
fn detection_des_cles_collees() {
    let v = load("secret-paste-cases.json");
    assert_eq!(v["prefixedMinLength"], config::PREFIXED_MIN_LEN);
    assert_eq!(v["entropyMinLength"], config::ENTROPY_MIN_LEN);
    assert_eq!(v["hexMinLength"], config::HEX_MIN_LEN);
    let hosts: Vec<&str> = v["ignoredUrlHosts"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
    assert_eq!(hosts, config::IGNORED_URL_HOSTS);
    let prefixes: Vec<&str> = v["prefixes"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
    assert_eq!(prefixes, config::SECRET_PREFIXES);
    for c in v["cases"].as_array().unwrap() {
        let text = match c.get("parts").and_then(Value::as_array) {
            Some(parts) => parts.iter().map(|p| p.as_str().unwrap()).collect::<String>(),
            None => c["text"].as_str().unwrap().to_owned(),
        };
        assert_eq!(looks_like_secret(&text), c["secret"].as_bool().unwrap(), "{}", c["name"]);
    }
}
