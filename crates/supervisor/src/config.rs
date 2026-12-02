//! Configuration du runtime : fichier TOML commenté (exemple : `synco-ai-runtime.example.toml`),
//! validé entièrement au démarrage et par `--check-config`.
//!
//! D1 : les secrets des fournisseurs LLM sont **dans la configuration du runtime**, jamais demandés
//! à l'API ; ils sont lus depuis un fichier (`api_key_file`, idéalement un identifiant systemd) ou
//! une variable d'environnement (`api_key_env`), jamais écrits en clair dans ce fichier.
//! D6 : plafonds de 09 §2, réglables ici ; l'org peut seulement les abaisser.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use synco_e2ee::runtime_cert::canonical_runtime_url;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Configuration complète, validée.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// URL publique canonique du runtime (01 §3), joignable en `wss://` par les navigateurs (D10).
    pub public_url: String,
    /// Origine de l'API Synco (`https://…`, sans chemin). `http://` admis seulement en boucle locale.
    pub api_url: String,
    /// Répertoire d'état (clés scellées, épinglages, autorisations). Aucun secret en clair.
    pub state_dir: PathBuf,
    /// Origines admises pour le WebSocket et la fiche publique (app web, Capacitor, Tauri).
    pub allowed_origins: Vec<String>,
    /// Écoute.
    #[serde(default)]
    pub listen: Listen,
    /// Scellement de la clé privée au repos (mesure 8).
    #[serde(default)]
    pub key_sealing: KeySealing,
    /// Délégations (D4).
    #[serde(default)]
    pub delegation: Delegation,
    /// Plafonds (D6).
    #[serde(default)]
    pub limits: Limits,
    /// Fournisseurs LLM (D1).
    #[serde(default)]
    pub llm: Llm,
    /// Bac à sable des workers (L06, docs/plan/10).
    #[serde(default)]
    pub sandbox: Sandbox,
    /// Dashboard (L08, docs/plan/11).
    #[serde(default)]
    pub dashboard: DashboardConfig,
    /// Mode autonome (12 §10.3).
    #[serde(default)]
    pub autonomy: Autonomy,
    /// Plans d'action de l'agent (12 §8.7).
    #[serde(default)]
    pub plan: PlanSettings,
    /// Outils web de l'agent (10 §4.2, L15-web) : service de recherche, lecture de pages, quotas.
    #[serde(default)]
    pub web: crate::sandbox::web_proxy::WebSettings,
    /// Relais CDN des fichiers d'espace lus par l'agent (10 §4.3, L15-cdn) : CDN de Synco, quotas.
    #[serde(default)]
    pub cdn: crate::sandbox::cdn_proxy::CdnSettings,
    /// Journal : `error`, `warn`, `info`, `debug`.
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Développement uniquement : accepte une `public_url` en `http://localhost|127.0.0.1`.
    #[serde(default)]
    pub dev_allow_http_public_url: bool,
}

fn default_log_level() -> String {
    "info".to_owned()
}

/// Adresses d'écoute.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    /// Endpoints publics (`/v1/…`), en HTTP derrière le mandataire TLS qui sert `public_url`.
    pub public: SocketAddr,
    /// Dashboard (L08).
    pub dashboard: SocketAddr,
    /// Mandataires de confiance devant `public` (adresse du client lue dans `X-Forwarded-For`).
    pub trust_proxy_hops: usize,
    /// Accepte une adresse d'écoute non locale, en HTTP sans chiffrement (mandataire TLS sur une
    /// autre machine d'un réseau de confiance). Refusé par défaut : le runtime ne termine pas TLS.
    #[serde(default)]
    pub allow_non_loopback_plain_http: bool,
}

impl Default for Listen {
    fn default() -> Self {
        Self {
            public: SocketAddr::from(([127, 0, 0, 1], 8790)),
            dashboard: SocketAddr::from(([127, 0, 0, 1], 8791)),
            trust_proxy_hops: 1,
            allow_non_loopback_plain_http: false,
        }
    }
}

/// Réglages du dashboard (L08, docs/plan/11). L'adresse d'écoute est `listen.dashboard`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DashboardConfig {
    /// Durée de conservation de l'historique, en jours (1 à 3650).
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Noms d'hôte supplémentaires admis dans `Host` (mandataire inverse), `hôte` ou `hôte:port`.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Mandataires de confiance devant le dashboard (0 à 4) : adresse du client lue dans
    /// `X-Forwarded-For` et protocole dans `X-Forwarded-Proto`. **Défaut 0** : ces en-têtes sont
    /// ignorés (ils sont forgeables sur une connexion directe). Distinct de `listen.trust_proxy_hops`.
    #[serde(default)]
    pub trust_proxy_hops: usize,
}

const fn default_retention_days() -> u32 {
    90
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self { retention_days: default_retention_days(), allowed_hosts: Vec::new(), trust_proxy_hops: 0 }
    }
}

/// Mode autonome (12 §10.3) : seule protection que l'API ne peut pas contourner (C1 §4.5).
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Autonomy {
    /// `false` : tout mandat `auto` est traité comme `plan` (aucune signature `rt1`) et signalé au
    /// dashboard.
    #[serde(default = "default_true")]
    pub allowed: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for Autonomy {
    fn default() -> Self {
        Self { allowed: true }
    }
}

/// Plans d'action de l'agent (12 §8.7).
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlanSettings {
    /// Actions d'agent exécutées en parallèle par plan : 4 par défaut, de 1 à 8 (refus au démarrage
    /// hors de cet intervalle).
    #[serde(default = "default_concurrency")]
    pub concurrency: u8,
}

const fn default_concurrency() -> u8 {
    4
}

impl Default for PlanSettings {
    fn default() -> Self {
        Self { concurrency: default_concurrency() }
    }
}

/// Mode de scellement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SealingMode {
    /// `systemd-creds` s'il est disponible, sinon phrase de passe.
    #[default]
    Auto,
    /// `systemd-creds` (TPM2 et/ou clé de l'hôte) obligatoire.
    SystemdCreds,
    /// Phrase de passe (Argon2id + AES-256-GCM).
    Passphrase,
}

/// Scellement de la clé privée (mesure 8).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct KeySealing {
    /// Mode.
    #[serde(default)]
    pub mode: SealingMode,
    /// `systemd-creds --user` (runtime lancé par un service utilisateur).
    #[serde(default)]
    pub systemd_creds_user: bool,
    /// Fichier contenant la phrase de passe (ex. identifiant systemd dans `$CREDENTIALS_DIRECTORY`).
    /// Absent : demandée sur le terminal au démarrage.
    pub passphrase_file: Option<PathBuf>,
}

/// Délégations.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    /// Plafond du runtime sur `exp − iat` (jours, 1 h à 30 j ; 09 §1).
    pub max_days: f64,
}

impl Default for Delegation {
    fn default() -> Self {
        Self { max_days: 30.0 }
    }
}

impl Delegation {
    /// Plafond en secondes.
    #[must_use]
    pub fn max_lifetime_secs(&self) -> u64 {
        let secs = (self.max_days * 86_400.0).round();
        if secs.is_finite() && (3_600.0..=30.0 * 86_400.0).contains(&secs) {
            // Borné ci-dessus : conversion sans perte.
            #[allow(clippy::as_conversions, reason = "valeur bornée à [3 600, 2 592 000]")]
            let s = secs as u64;
            s
        } else {
            30 * 86_400
        }
    }
}

/// Plafonds (09 §2). Valeurs par défaut = propositions adoptées (D6).
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Appels au fournisseur par tour.
    pub max_steps_per_turn: u64,
    /// Tokens cumulés par conversation.
    pub max_tokens_per_conversation: u64,
    /// Tokens par tour.
    pub max_tokens_per_turn: u64,
    /// Durée d'un tour (s).
    pub max_turn_duration_secs: u64,
    /// Tokens de sortie par appel.
    pub max_output_tokens_per_call: u64,
    /// Taille d'un résultat d'outil (octets).
    pub max_tool_result_bytes: u64,
    /// Arrêt du worker après inactivité (s).
    pub idle_shutdown_secs: u64,
    /// Workers simultanés par utilisateur.
    pub max_workers_per_user: usize,
    /// Workers simultanés par runtime.
    pub max_workers: usize,
    /// RAM par worker, `memory.max` (Mio) — appliqué par le bac à sable (L06).
    pub worker_memory_max_mib: u64,
    /// **Ignorée** (D6 révisée, PC12) : `memory.high` n'est pas appliqué aux workers. La clé reste
    /// acceptée pour qu'un ancien fichier de configuration soit lu sans erreur (formats
    /// rétrocompatibles) ; `--check-config` avertit qu'elle est sans effet. Plus validée.
    pub worker_memory_high_mib: Option<u64>,
    /// CPU par worker en pour cent d'un cœur (`cpu.max`).
    pub worker_cpu_percent: u64,
    /// `pids.max`.
    pub worker_pids_max: u64,
    /// Tampon de reprise : évènements par conversation.
    pub replay_buffer_events: usize,
    /// Tampon de reprise : octets par conversation.
    pub replay_buffer_bytes: usize,
    /// `signed_request` du worker : débit par seconde.
    pub worker_signed_requests_per_sec: u32,
    /// `signed_request` du worker : rafale.
    pub worker_signed_requests_burst: u32,
    /// Délai laissé aux workers pour finir l'étape en cours à l'arrêt (`SIGTERM`), en secondes.
    pub shutdown_grace_secs: u64,
    /// Plafond de sécurité des épingles RSA par org, archives comprises (PC28, 06 §4.3).
    pub max_member_pins_per_org: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_steps_per_turn: 25,
            max_tokens_per_conversation: 2_000_000,
            max_tokens_per_turn: 300_000,
            max_turn_duration_secs: 1_800,
            max_output_tokens_per_call: 4_096,
            max_tool_result_bytes: 256 * 1024,
            idle_shutdown_secs: 60,
            max_workers_per_user: 3,
            max_workers: 8,
            worker_memory_max_mib: 512,
            worker_memory_high_mib: None,
            worker_cpu_percent: 100,
            worker_pids_max: 64,
            replay_buffer_events: 2_000,
            replay_buffer_bytes: 4 * 1024 * 1024,
            worker_signed_requests_per_sec: 20,
            worker_signed_requests_burst: 50,
            shutdown_grace_secs: 30,
            max_member_pins_per_org: crate::member_pins::DEFAULT_MAX_PINS_PER_ORG,
        }
    }
}

/// Bac à sable des workers (L06).
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Sandbox {
    /// Base du sous-arbre cgroup v2 délégué (défaut : le cgroup du service, `Delegate=yes`).
    pub cgroup_root: Option<PathBuf>,
    /// Répertoire des sockets du mandataire LLM (défaut : `<state_dir>/workers`).
    pub run_dir: Option<PathBuf>,
}

impl Config {
    /// Réglages effectifs du bac à sable.
    #[must_use]
    pub fn sandbox_settings(&self) -> crate::sandbox::SandboxSettings {
        crate::sandbox::SandboxSettings {
            program: None,
            cgroup_root: self.sandbox.cgroup_root.clone(),
            run_dir: self.sandbox.run_dir.clone().unwrap_or_else(|| self.state_dir.join("workers")),
        }
    }
}

/// Fournisseurs LLM.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Llm {
    /// Par identifiant de fournisseur (`openai`, `mistral`, `gemini`, `anthropic`, `custom`, `gateway`), celui de la
    /// politique de l'org (`GET /llm-policy`).
    #[serde(default)]
    pub providers: BTreeMap<String, Provider>,
}

/// Un fournisseur LLM configuré dans le runtime.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    /// URL de base de l'API du fournisseur (compatible OpenAI). Pour `gateway`, l'URL vient de la
    /// politique de l'org.
    pub base_url: Option<String>,
    /// Fichier contenant la clé API (lu au démarrage, gardé en mémoire effacée à la libération).
    pub api_key_file: Option<PathBuf>,
    /// Variable d'environnement contenant la clé API. Elle reste dans l'environnement du processus
    /// (la retirer exige `unsafe` en Rust 2024) : préférer `api_key_file` ; L06 vide
    /// l'environnement des workers (`env_clear`).
    pub api_key_env: Option<String>,
    /// Tarif indicatif (€ / million de tokens d'entrée), pour le dashboard.
    pub input_eur_per_mtok: Option<f64>,
    /// Tarif indicatif (€ / million de tokens de sortie).
    pub output_eur_per_mtok: Option<f64>,
}

const KNOWN_PROVIDERS: [&str; 6] = ["openai", "mistral", "gemini", "anthropic", "gateway", "custom"];

/// Secret d'un fournisseur, en mémoire seulement.
pub struct ProviderSecret(pub Zeroizing<Vec<u8>>);

impl core::fmt::Debug for ProviderSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ProviderSecret(***)")
    }
}

fn invalid(msg: impl Into<String>) -> Error {
    Error::Config(msg.into())
}

/// `http://` admis seulement vers une adresse de boucle locale (tests, développement).
fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

impl Config {
    /// Lit et valide un fichier.
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).map_err(|e| invalid(format!("lecture de {} : {e}", path.display())))?;
        Self::parse(&text)
    }

    /// Lit et valide un texte TOML.
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text).map_err(|e| invalid(format!("TOML invalide : {e}")))?;
        config.validate()?;
        Ok(config)
    }

    /// Contrôles de cohérence (sans effet de bord ni lecture de secret).
    pub fn validate(&self) -> Result<()> {
        // Un socket Unix tient en 108 octets : `<run_dir>/w-<n>-<pid>/llm.sock` doit y entrer.
        let run_dir = self.sandbox_settings().run_dir;
        if !run_dir.is_absolute() || run_dir.as_os_str().len() > 72 {
            return Err(invalid("sandbox.run_dir (ou state_dir) : chemin absolu de 72 octets au plus"));
        }
        if self.sandbox.cgroup_root.as_ref().is_some_and(|p| !p.starts_with(crate::sandbox::cgroup::CGROUP_FS)) {
            return Err(invalid("sandbox.cgroup_root : sous /sys/fs/cgroup attendu"));
        }
        let canonical = canonical_runtime_url(&self.public_url, self.dev_allow_http_public_url)
            .map_err(|_| invalid("public_url : URL https canonique attendue (01 §3)"))?;
        if canonical != self.public_url {
            return Err(invalid(format!("public_url : écrire la forme canonique « {canonical} »")));
        }
        let api = reqwest::Url::parse(&self.api_url).map_err(|_| invalid("api_url : URL invalide"))?;
        let host = api.host_str().unwrap_or_default();
        let scheme_ok = api.scheme() == "https" || (api.scheme() == "http" && is_loopback_host(host));
        if !scheme_ok
            || !api.username().is_empty()
            || api.password().is_some()
            || api.query().is_some()
            || api.fragment().is_some()
            || !matches!(api.path(), "" | "/")
            || self.api_url.ends_with('/')
        {
            return Err(invalid(
                "api_url : origine https sans chemin ni barre finale (http seulement en boucle locale)",
            ));
        }
        for (name, addr) in [("listen.public", self.listen.public), ("listen.dashboard", self.listen.dashboard)] {
            if !addr.ip().is_loopback() && !self.listen.allow_non_loopback_plain_http {
                return Err(invalid(format!(
                    "{name} : adresse de boucle locale attendue (HTTP sans TLS derrière le mandataire) ; \
                     sinon listen.allow_non_loopback_plain_http = true"
                )));
            }
        }
        if !(1..=3650).contains(&self.dashboard.retention_days) {
            return Err(invalid("dashboard.retention_days : de 1 à 3650"));
        }
        if self.dashboard.allowed_hosts.iter().any(|h| {
            h.is_empty() || h.len() > 255 || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b))
        }) {
            return Err(invalid("dashboard.allowed_hosts : noms d'hôte simples (lettres, chiffres, - . : [ ])"));
        }
        if self.dashboard.trust_proxy_hops > 4 {
            return Err(invalid("dashboard.trust_proxy_hops : au plus 4"));
        }
        if self.listen.trust_proxy_hops > 4 {
            return Err(invalid("listen.trust_proxy_hops : au plus 4"));
        }
        if !self.state_dir.is_absolute() {
            return Err(invalid("state_dir : chemin absolu attendu"));
        }
        if self.allowed_origins.is_empty() {
            return Err(invalid("allowed_origins : au moins l'origine de l'app"));
        }
        for origin in &self.allowed_origins {
            let ok = !origin.ends_with('/')
                && !origin.contains(['*', ' ', '|'])
                && reqwest::Url::parse(origin).is_ok_and(|u| matches!(u.path(), "" | "/") && u.query().is_none());
            if !ok {
                return Err(invalid(format!("allowed_origins : origine invalide « {origin} » (ni joker ni chemin)")));
            }
        }
        if !matches!(self.log_level.as_str(), "error" | "warn" | "info" | "debug") {
            return Err(invalid("log_level : error, warn, info ou debug"));
        }
        let days = self.delegation.max_days;
        if !(days.is_finite() && (1.0 / 24.0..=30.0).contains(&days)) {
            return Err(invalid("delegation.max_days : entre 1/24 (1 h) et 30"));
        }
        if !(1..=8).contains(&self.plan.concurrency) {
            return Err(invalid("plan.concurrency : de 1 à 8"));
        }
        self.limits.validate()?;
        crate::sandbox::web_proxy::validate_settings(&self.web).map_err(invalid)?;
        crate::sandbox::cdn_proxy::validate_settings(&self.cdn).map_err(invalid)?;
        for (id, p) in &self.llm.providers {
            if !KNOWN_PROVIDERS.contains(&id.as_str()) {
                return Err(invalid(format!("llm.providers.{id} : fournisseur inconnu")));
            }
            if p.api_key_file.is_some() && p.api_key_env.is_some() {
                return Err(invalid(format!("llm.providers.{id} : api_key_file OU api_key_env")));
            }
            if id == "gateway" && (p.api_key_file.is_some() || p.api_key_env.is_some()) {
                return Err(invalid("llm.providers.gateway : pas de clé, la passerelle reçoit un ticket sgt1"));
            }
            // B1 : l'URL d'un fournisseur (et donc la destination de sa clé) vient de cette
            // configuration, jamais de la politique fournie par l'API ; seule `gateway` (sans clé)
            // peut prendre l'URL publique de la politique.
            if id != "gateway" && p.base_url.is_none() {
                return Err(invalid(format!("llm.providers.{id}.base_url : obligatoire")));
            }
            if let Some(url) = &p.base_url {
                let ok = reqwest::Url::parse(url).is_ok_and(|u| {
                    u.scheme() == "https"
                        || (u.scheme() == "http" && is_loopback_host(u.host_str().unwrap_or_default()))
                });
                if !ok {
                    return Err(invalid(format!("llm.providers.{id}.base_url : https attendu")));
                }
                // PC153 : la clé Anthropic (`x-api-key`) n'est envoyée qu'à `api.anthropic.com`.
                if id == "anthropic" && !crate::sandbox::proxy::anthropic_base_url_allowed(url) {
                    return Err(invalid("llm.providers.anthropic.base_url : l'hôte doit être api.anthropic.com"));
                }
            }
            for price in [p.input_eur_per_mtok, p.output_eur_per_mtok].into_iter().flatten() {
                if !(price.is_finite() && price >= 0.0) {
                    return Err(invalid(format!("llm.providers.{id} : tarif invalide")));
                }
            }
        }
        Ok(())
    }

    /// Avertissements de `--check-config` (configuration valide mais probablement incohérente).
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.limits.worker_memory_high_mib.is_some() {
            out.push(
                "limits.worker_memory_high_mib est ignoré : memory.high n'est pas appliqué aux workers (sans espace \
                 d'échange, il les ralentit au lieu de les laisser être tués à memory.max ; docs/plan/10 §5, décision en attente)"
                    .to_owned(),
            );
        }
        if self.listen.trust_proxy_hops == 0 {
            out.push(
                "listen.trust_proxy_hops = 0 : derrière un mandataire, toutes les connexions sembleront venir de lui \
                 (limites par adresse partagées) ; mettre 1 pour un mandataire"
                    .to_owned(),
            );
        }
        if self.listen.allow_non_loopback_plain_http {
            out.push(
                "listen.allow_non_loopback_plain_http : le trafic entre le mandataire et le runtime n'est pas chiffré"
                    .to_owned(),
            );
            if !self.listen.public.ip().is_loopback() && self.listen.trust_proxy_hops == 0 {
                out.push("écoute non locale sans mandataire déclaré : le runtime serait exposé sans TLS".to_owned());
            }
        }
        if self.dev_allow_http_public_url {
            out.push("dev_allow_http_public_url : réservé au développement".to_owned());
        }
        out
    }

    /// Hôtes de Synco déduits de la configuration, refusés par `web_fetch` (10 §4.2) : API, URL publique
    /// du runtime, passerelle configurée.
    #[must_use]
    pub fn derived_synco_hosts(&self) -> Vec<String> {
        let gateway = self.llm.providers.get("gateway").and_then(|p| p.base_url.clone());
        [Some(self.api_url.clone()), Some(self.public_url.clone()), gateway, self.cdn.base_url.clone()]
            .into_iter()
            .flatten()
            .filter_map(|u| reqwest::Url::parse(&u).ok()?.host_str().map(str::to_owned))
            .collect()
    }

    /// Proxy `web` (10 §4.2) : clé du service lue ici (jamais journalisée ni transmise au worker).
    pub fn web_proxy(&self) -> Result<std::sync::Arc<crate::sandbox::web_proxy::WebProxy>> {
        let search = match &self.web.search {
            Some(s) => Some(crate::sandbox::web_proxy::SearchService::from_settings(s).map_err(invalid)?),
            None => None,
        };
        crate::sandbox::web_proxy::WebProxy::new(search, &self.web, self.derived_synco_hosts())
            .map_err(|e| invalid(e.to_owned()))
    }

    /// Relais `cdn` (10 §4.3) : `None` sans `[cdn] base_url`.
    pub fn cdn_proxy(&self) -> Result<Option<std::sync::Arc<crate::sandbox::cdn_proxy::CdnProxy>>> {
        crate::sandbox::cdn_proxy::CdnProxy::from_settings(&self.cdn).map_err(|e| invalid(e.to_owned()))
    }

    /// Lit les secrets des fournisseurs (D1). Jamais journalisés.
    pub fn read_provider_secrets(&self) -> Result<BTreeMap<String, ProviderSecret>> {
        let mut out = BTreeMap::new();
        for (id, p) in &self.llm.providers {
            let raw: Option<Zeroizing<Vec<u8>>> = if let Some(path) = &p.api_key_file {
                let bytes = std::fs::read(path)
                    .map_err(|e| invalid(format!("llm.providers.{id}.api_key_file illisible : {}", e.kind())))?;
                Some(Zeroizing::new(bytes))
            } else if let Some(var) = &p.api_key_env {
                let value =
                    std::env::var(var).map_err(|_| invalid(format!("llm.providers.{id} : variable {var} absente")))?;
                Some(Zeroizing::new(value.into_bytes()))
            } else {
                None
            };
            if let Some(mut bytes) = raw {
                while bytes.last().is_some_and(u8::is_ascii_whitespace) {
                    bytes.pop();
                }
                if bytes.is_empty() || bytes.len() > runtime_protocol::pipe::MAX_CREDENTIAL_LEN {
                    return Err(invalid(format!("llm.providers.{id} : clé vide ou trop longue")));
                }
                out.insert(id.clone(), ProviderSecret(bytes));
            }
        }
        Ok(out)
    }
}

impl Limits {
    fn validate(&self) -> Result<()> {
        let positive = [
            ("max_steps_per_turn", self.max_steps_per_turn),
            ("max_tokens_per_conversation", self.max_tokens_per_conversation),
            ("max_tokens_per_turn", self.max_tokens_per_turn),
            ("max_turn_duration_secs", self.max_turn_duration_secs),
            ("max_output_tokens_per_call", self.max_output_tokens_per_call),
            ("max_tool_result_bytes", self.max_tool_result_bytes),
            ("idle_shutdown_secs", self.idle_shutdown_secs),
            ("worker_memory_max_mib", self.worker_memory_max_mib),
            ("worker_cpu_percent", self.worker_cpu_percent),
            ("worker_pids_max", self.worker_pids_max),
        ];
        for (name, v) in positive {
            if v == 0 {
                return Err(invalid(format!("limits.{name} : ≥ 1")));
            }
        }
        if self.max_workers == 0 || self.max_workers_per_user == 0 {
            return Err(invalid("limits.max_workers et max_workers_per_user : ≥ 1"));
        }
        if self.replay_buffer_events == 0
            || self.replay_buffer_bytes < runtime_protocol::client::MAX_RUNTIME_FRAME_BYTES
        {
            return Err(invalid("limits.replay_buffer_* : au moins 1 évènement et 1 Mio"));
        }
        if self.max_member_pins_per_org == 0 {
            return Err(invalid("limits.max_member_pins_per_org : ≥ 1"));
        }
        if self.worker_signed_requests_per_sec == 0 || self.worker_signed_requests_burst == 0 {
            return Err(invalid("limits.worker_signed_requests_* : ≥ 1"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"
public_url = "https://runtime.example.com"
api_url = "https://api.example.com"
state_dir = "/var/lib/synco-ai-runtime"
allowed_origins = ["https://app.example.com"]
"#;

    #[test]
    fn minimale() {
        let c = Config::parse(MIN).unwrap();
        assert_eq!(c.limits, Limits::default());
        assert_eq!(c.delegation.max_lifetime_secs(), 30 * 86_400);
        assert_eq!(c.key_sealing.mode, SealingMode::Auto);
    }

    #[test]
    fn autonomie_et_concurrence_des_plans() {
        let c = Config::parse(MIN).unwrap();
        assert!(c.autonomy.allowed, "autonomie permise par défaut (12 §10.3)");
        assert_eq!(c.plan.concurrency, 4);
        let c = Config::parse(&format!("{MIN}\n[autonomy]\nallowed = false\n[plan]\nconcurrency = 8\n")).unwrap();
        assert!(!c.autonomy.allowed);
        assert_eq!(c.plan.concurrency, 8);
        for bad in ["0", "9", "255"] {
            assert!(
                Config::parse(&format!("{MIN}\n[plan]\nconcurrency = {bad}\n")).is_err(),
                "{bad} refusé au démarrage"
            );
        }
    }

    #[test]
    fn section_web() {
        let ok = format!(
            "{MIN}\n[web.search]\nprovider = \"staan\"\nbase_url = \"https://api.staan.ai/v2\"\napi_key_env = \"SYNCO_TEST_STAAN\"\n"
        );
        let c = Config::parse(&ok).unwrap();
        assert!(c.web.fetch.enabled, "lecture permise par défaut");
        assert!(c.derived_synco_hosts().contains(&"api.example.com".to_owned()));
        for bad in [
            "[web.search]\nprovider = \"google\"\nbase_url = \"https://x.example\"\napi_key_env = \"K\"\n",
            "[web.search]\nprovider = \"staan\"\nbase_url = \"http://api.staan.ai/v2\"\napi_key_env = \"K\"\n",
            "[web.search]\nprovider = \"staan\"\nbase_url = \"https://api.staan.ai/v2\"\n",
            "[web.search]\nprovider = \"brave\"\nbase_url = \"https://localhost\"\napi_key_env = \"K\"\n",
            "[web.quotas]\nfetch_per_hour = 0\n",
            "[web]\napi_key = \"en-clair\"\n",
        ] {
            assert!(Config::parse(&format!("{MIN}\n{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn section_cdn() {
        let c = Config::parse(MIN).unwrap();
        assert!(c.cdn.base_url.is_none() && c.cdn_proxy().unwrap().is_none(), "sans [cdn], aucun relais");
        let ok = format!("{MIN}\n[cdn]\nbase_url = \"https://cdn.example.com\"\n[cdn.quotas]\nper_window = 5\n");
        let c = Config::parse(&ok).unwrap();
        assert_eq!((c.cdn.quotas.per_window, c.cdn.quotas.per_worker), (5, 100));
        assert!(c.cdn_proxy().unwrap().is_some());
        // L'hôte du CDN est refusé par `web_fetch` sans être listé dans `web.synco_hosts`.
        assert!(c.derived_synco_hosts().contains(&"cdn.example.com".to_owned()));
        for bad in [
            "[cdn]\nbase_url = \"http://cdn.example.com\"\n",
            "[cdn]\nbase_url = \"https://cdn.example.com/v1\"\n",
            "[cdn]\nbase_url = \"https://127.0.0.1\"\n",
            "[cdn]\nbase_url = \"https://localhost\"\n",
            "[cdn]\nbase_url = \"https://cdn.example.com:8443\"\n",
            "[cdn.quotas]\nper_window = 0\n",
            "[cdn]\nurl = \"https://cdn.example.com\"\n",
        ] {
            assert!(Config::parse(&format!("{MIN}\n{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn exemple_du_depot_valide() {
        let text = include_str!("../synco-ai-runtime.example.toml");
        let c = Config::parse(text).unwrap();
        assert!(c.llm.providers.contains_key("openai"));
    }

    #[test]
    fn refus() {
        for (from, to) in [
            ("https://runtime.example.com", "http://runtime.example.com"),
            ("https://runtime.example.com", "https://Runtime.example.com/"),
            ("https://api.example.com", "http://api.example.com"),
            ("https://api.example.com", "https://api.example.com/synco"),
            ("/var/lib/synco-ai-runtime", "relatif"),
            (r#"["https://app.example.com"]"#, r#"["*"]"#),
            (r#"["https://app.example.com"]"#, "[]"),
        ] {
            assert!(Config::parse(&MIN.replace(from, to)).is_err(), "{to}");
        }
        assert!(Config::parse(&format!("{MIN}\ninconnu = 1\n")).is_err(), "champ inconnu");
        assert!(Config::parse(&format!("{MIN}\n[delegation]\nmax_days = 31\n")).is_err());
        assert!(Config::parse(&format!("{MIN}\n[limits]\nmax_workers = 0\n")).is_err());
        assert!(
            Config::parse(&format!("{MIN}\n[llm.providers.gateway]\napi_key_env = \"X\"\n")).is_err(),
            "pas de clé pour la passerelle"
        );
        assert!(Config::parse(&format!("{MIN}\n[llm.providers.inconnu]\n")).is_err());
        // B1 : un fournisseur (avec ou sans clé) sans URL configurée est refusé ; la passerelle peut
        // prendre l'URL de la politique.
        assert!(Config::parse(&format!("{MIN}\n[llm.providers.openai]\napi_key_env = \"X\"\n")).is_err());
        assert!(Config::parse(&format!("{MIN}\n[llm.providers.custom]\n")).is_err());
        assert!(Config::parse(&format!("{MIN}\n[llm.providers.gateway]\n")).is_ok());
        // PC153 : la clé Anthropic ne part que vers api.anthropic.com.
        let anthropic =
            |url: &str| format!("{MIN}\n[llm.providers.anthropic]\nbase_url = \"{url}\"\napi_key_env = \"X\"\n");
        assert!(Config::parse(&anthropic("https://api.anthropic.com/v1")).is_ok());
        assert!(Config::parse(&anthropic("https://api.example.com/v1")).is_err());
        assert!(Config::parse(&anthropic("https://api.anthropic.com.evil.example/v1")).is_err());
        // `worker_memory_high_mib` présent → avertissement. Rétrocompatibilité : un ancien fichier
        // (même avec une valeur qui ne passait pas l'ancienne validation) reste lu sans erreur.
        for v in ["448", "0", "9999"] {
            let c = Config::parse(&format!("{MIN}\n[limits]\nworker_memory_high_mib = {v}\n")).unwrap();
            assert!(c.warnings().iter().any(|w| w.contains("worker_memory_high_mib")), "{v}");
            assert_eq!(c.limits.worker_memory_max_mib, 512, "le reste des limites est inchangé");
        }
        let c = Config::parse(&format!("{MIN}\n[limits]\nworker_memory_max_mib = 256\nworker_memory_high_mib = 448\n"))
            .unwrap();
        assert_eq!(c.limits.worker_memory_max_mib, 256, "high > max n'est plus une erreur : la valeur est ignorée");
        assert!(!Config::parse(MIN).unwrap().warnings().iter().any(|w| w.contains("worker_memory_high_mib")));
        let open = "[listen]\npublic = \"0.0.0.0:8790\"\ndashboard = \"127.0.0.1:8791\"\ntrust_proxy_hops = 1\n";
        assert!(Config::parse(&format!("{MIN}\n{open}")).is_err(), "écoute non locale refusée");
        let c = Config::parse(&format!("{MIN}\n{open}allow_non_loopback_plain_http = true\n")).unwrap();
        assert!(!c.warnings().is_empty());
        assert!(Config::parse(MIN).unwrap().warnings().is_empty());
    }

    #[test]
    fn boucle_locale_pour_les_tests() {
        let c = Config::parse(&MIN.replace("https://api.example.com", "http://127.0.0.1:4000")).unwrap();
        assert_eq!(c.api_url, "http://127.0.0.1:4000");
    }
}
