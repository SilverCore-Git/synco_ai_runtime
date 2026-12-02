//! Interface de lancement des workers : **le point de branchement de L06** (bac à sable).
//!
//! Le superviseur ne sait pas *comment* un worker est lancé ni isolé ; il demande à un
//! [`WorkerLauncher`] un [`SpawnedWorker`] = un canal d'octets bidirectionnel (le pipe de 06 §1,
//! cadré par `runtime_protocol::pipe`) et une poignée de contrôle du process ([`WorkerProcess`]).
//! Tout le reste (protocole, clés, bail, routage des WebSocket, arrêt) est indépendant du lanceur.
//!
//! - L05 fournit [`InProcessStubLauncher`] : le bouchon de `synco-ai-runtime-worker` tourne dans
//!   une tâche du superviseur, relié par un `tokio::io::duplex`. **Aucune isolation** : réservé aux
//!   tests et au développement.
//! - L06 : [`crate::sandbox::SandboxLauncher`] lance un vrai processus isolé (`socketpair` sur le
//!   descripteur 3, espaces de noms, seccomp, landlock, cgroup v2 avec [`ResourceLimits`], réseau
//!   réduit au mandataire LLM de [`WorkerSpec::llm`]) ; `cli.rs` le branche à la place du bouchon.

use std::future::Future;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};

/// Futur envoyable et boxé (traits compatibles `dyn`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Canal d'octets vers le worker (pipe de 06 §1).
pub trait WorkerIo: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> WorkerIo for T {}

/// Plafonds du process (09 §2), appliqués par le cgroup du worker (L06).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// `memory.max` (octets).
    pub memory_max_bytes: u64,
    /// `cpu.max` en pour cent d'un cœur (100 = `100000 100000`).
    pub cpu_max_percent: u64,
    /// `pids.max`.
    pub pids_max: u64,
}

/// Ce que le lanceur doit savoir pour lancer **un** worker. Aucun secret : les clés passent
/// ensuite par le pipe (trames `0x02`), jamais par l'environnement, les arguments ou le disque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerSpec {
    /// Conversation (nom du cgroup, journal).
    pub session_id: String,
    /// Propriétaire (journal, comptage).
    pub user_id: String,
    /// Plafonds.
    pub resources: ResourceLimits,
    /// Fournisseur LLM joignable par le worker, **seul** accès réseau (mandataire du superviseur,
    /// docs/plan/10 §4). L'API n'est jointe que par `signed_request` (06 §4). `None` : aucun.
    pub llm: Option<LlmRoute>,
    /// Proxy `web` (10 §4.2) : seulement si le bail rend `webAllowed` et si le lanceur a un service de
    /// recherche ; le socket est posé à côté de celui du mandataire LLM (exige `llm`).
    pub web: Option<crate::sandbox::web_proxy::WebRoute>,
    /// Relais `cdn` (10 §4.3) : seulement si le lanceur a un `[cdn] base_url` ; le socket est posé à côté de
    /// celui du mandataire LLM (exige `llm`). Le droit de lire est celui de la délégation (clés d'espace) et de
    /// l'API (route `files/:fileId/download`) ; le superviseur borne et relaie.
    pub cdn: Option<crate::sandbox::cdn_proxy::CdnRoute>,
    /// Worker **enfant** (15 §2.3, 10 §5) : cgroup frère `c-<n>-<pid>` au lieu de `w-<n>-<pid>` ; les plafonds
    /// serrés (256 Mio, 32 processus, 1 CPU) sont dans [`Self::resources`].
    pub child: bool,
}

/// Outils web d'un lanceur (section `[web.search]` valide).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebTools {
    /// Service déclaré (`staan`, `mojeek`, `searxng`, `brave`).
    pub provider: &'static str,
    /// `web_fetch` permis.
    pub fetch: bool,
}

/// Route du mandataire LLM d'un worker. Aucun secret : la clé du fournisseur reste dans le
/// mandataire (D1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmRoute {
    /// Identifiant du fournisseur (`openai`, `mistral`, `gemini`, `custom`, `gateway`).
    pub provider: String,
    /// URL de base (`https://…`), celle d'`init.llm.baseUrl` : configuration du runtime, ou, pour
    /// `gateway` seulement, URL publique de la politique de l'org.
    pub base_url: String,
    /// Quotas appliqués par le mandataire (D6, `init.limits`).
    pub budget: LlmBudget,
    /// Modèles que ce worker peut demander (15 §6.7) : `{ main, light, strong }` du fournisseur de la
    /// conversation, ou le seul modèle autorisé d'un enfant sur un autre fournisseur. Le mandataire
    /// refuse tout autre `model` (`403 proxy_model_forbidden`) ; **vide = tout refusé**.
    pub allowed_models: ModelSet,
    /// Compteurs de tokens **partagés** (15 §2.5, §6.8, 10 §4.1) : celui de la conversation (parent et enfants), et
    /// pour un enfant son quota propre. Chaque appel est admis seulement s'il tient dans **tous**, et facturé à tous.
    pub meters: Vec<TokenMeter>,
}

/// Compteur de tokens partagé entre plusieurs routes du mandataire (10 §4.1) : fenêtre « tour »
/// (`window_secs`) et total sur la vie du compteur. Un clone partage l'état. Le superviseur observe
/// [`Self::exhausted`] pour arrêter un enfant dont le budget est épuisé (15 §2.5, G5).
#[derive(Debug, Clone)]
pub struct TokenMeter(std::sync::Arc<MeterInner>);

#[derive(Debug)]
struct MeterInner {
    /// Code du refus au mandataire (`proxy_token_budget`, `proxy_child_token_budget`).
    code: &'static str,
    max_turn: u64,
    max_total: u64,
    window: std::time::Duration,
    state: std::sync::Mutex<MeterState>,
    changed: tokio::sync::Notify,
}

#[derive(Debug)]
struct MeterState {
    start: std::time::Instant,
    turn: u64,
    total: u64,
}

impl PartialEq for TokenMeter {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for TokenMeter {}

impl TokenMeter {
    /// Compteur borné à `max_turn` tokens par fenêtre de `window_secs` et `max_total` sur sa vie.
    #[must_use]
    pub fn new(code: &'static str, max_turn: u64, max_total: u64, window_secs: u64) -> Self {
        Self(std::sync::Arc::new(MeterInner {
            code,
            max_turn,
            max_total,
            window: std::time::Duration::from_secs(window_secs.max(1)),
            state: std::sync::Mutex::new(MeterState { start: std::time::Instant::now(), turn: 0, total: 0 }),
            changed: tokio::sync::Notify::new(),
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MeterState> {
        let mut g = self.0.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = std::time::Instant::now();
        if now.saturating_duration_since(g.start) >= self.0.window {
            g.start = now;
            g.turn = 0;
        }
        g
    }

    /// `estimate` tokens tiennent-ils encore ? `Err(code)` sinon.
    pub fn admit(&self, estimate: u64) -> Result<(), &'static str> {
        let g = self.lock();
        if g.turn.saturating_add(estimate) > self.0.max_turn || g.total.saturating_add(estimate) > self.0.max_total {
            return Err(self.0.code);
        }
        Ok(())
    }

    /// Facture `tokens` (après l'appel) et réveille les observateurs.
    pub fn charge(&self, tokens: u64) {
        {
            let mut g = self.lock();
            g.turn = g.turn.saturating_add(tokens);
            g.total = g.total.saturating_add(tokens);
        }
        self.0.changed.notify_waiters();
    }

    /// Plafond atteint (fenêtre ou total) : plus aucun appel ne peut passer.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        let g = self.lock();
        g.turn >= self.0.max_turn || g.total >= self.0.max_total
    }

    /// Tokens facturés sur la vie du compteur.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.lock().total
    }

    /// Attend la prochaine facturation.
    pub async fn changed(&self) {
        self.0.changed.notified().await;
    }
}

/// Ensemble de modèles autorisés d'une route, **partagé** entre le mandataire et le superviseur : quand `llm-policy`
/// change (modèle retiré par l'admin), le superviseur met l'ensemble à jour et le mandataire refuse aussitôt le modèle
/// retiré, sans relancer le worker (15 §6.7). Un clone partage l'état.
#[derive(Debug, Clone, Default)]
pub struct ModelSet(std::sync::Arc<std::sync::RwLock<std::sync::Arc<[String]>>>);

impl ModelSet {
    /// Remplace l'ensemble (vide = tout refusé).
    pub fn set(&self, models: Vec<String>) {
        let fresh: std::sync::Arc<[String]> = models.into();
        match self.0.write() {
            Ok(mut g) => *g = fresh,
            Err(poisoned) => *poisoned.into_inner() = fresh,
        }
    }

    /// Ensemble courant.
    #[must_use]
    pub fn snapshot(&self) -> std::sync::Arc<[String]> {
        match self.0.read() {
            Ok(g) => std::sync::Arc::clone(&g),
            Err(poisoned) => std::sync::Arc::clone(&poisoned.into_inner()),
        }
    }
}

impl PartialEq for ModelSet {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot() == other.snapshot()
    }
}
impl Eq for ModelSet {}

impl From<Vec<String>> for ModelSet {
    fn from(models: Vec<String>) -> Self {
        let set = Self::default();
        set.set(models);
        set
    }
}

/// Quotas d'appels LLM d'un worker, appliqués par le mandataire (D6 ; valeurs d'`init.limits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LlmBudget {
    /// Appels au fournisseur par fenêtre de `max_turn_duration_secs` (≈ par tour).
    pub max_steps_per_turn: u64,
    /// Tokens par fenêtre de `max_turn_duration_secs` (≈ par tour).
    pub max_tokens_per_turn: u64,
    /// Tokens sur toute la vie du worker (borne de la conversation).
    pub max_tokens_per_conversation: u64,
    /// Fenêtre (s) ; aussi durée maximale d'un appel (avec le plafond de 10 min).
    pub max_turn_duration_secs: u64,
    /// Tokens de sortie par appel (estimation avant l'appel).
    pub max_output_tokens_per_call: u64,
}

impl Default for LlmBudget {
    /// Valeurs de 09 §2.
    fn default() -> Self {
        Self {
            max_steps_per_turn: 25,
            max_tokens_per_turn: 300_000,
            max_tokens_per_conversation: 2_000_000,
            max_turn_duration_secs: 1_800,
            max_output_tokens_per_call: 4_096,
        }
    }
}

impl LlmBudget {
    /// Depuis les plafonds transmis au worker.
    #[must_use]
    pub const fn from_limits(l: &runtime_protocol::pipe::WorkerLimits) -> Self {
        Self {
            max_steps_per_turn: l.max_steps_per_turn,
            max_tokens_per_turn: l.max_tokens_per_turn,
            max_tokens_per_conversation: l.max_tokens_per_conversation,
            max_turn_duration_secs: l.max_turn_duration_secs,
            max_output_tokens_per_call: l.max_output_tokens_per_call,
        }
    }
}

/// Fin d'un worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerExit {
    /// Code de sortie (0 = normal).
    Exited(i32),
    /// Tué par un signal.
    Signaled(i32),
    /// Inconnue (tâche interrompue, process perdu).
    Unknown,
}

impl WorkerExit {
    /// Sortie normale ?
    #[must_use]
    pub const fn is_clean(self) -> bool {
        matches!(self, Self::Exited(0))
    }
}

/// Consommation lue dans le cgroup du worker (06 §5) ; aucun contenu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceUsage {
    /// `memory.current`.
    pub memory_current: u64,
    /// `memory.peak`.
    pub memory_peak: u64,
    /// `cpu.stat` `usage_usec`.
    pub cpu_usage_usec: u64,
}

/// Contrôle du process d'un worker.
pub trait WorkerProcess: Send {
    /// Tue immédiatement (`SIGKILL`). Idempotent.
    fn kill(&mut self);
    /// Attend la fin.
    fn wait(&mut self) -> BoxFuture<'_, WorkerExit>;
    /// Consommation courante (cgroup), si le lanceur la mesure.
    fn usage(&self) -> Option<ResourceUsage>;
    /// PID, si c'est un process.
    fn pid(&self) -> Option<u32>;
}

/// Worker lancé.
pub struct SpawnedWorker {
    /// Pipe.
    pub io: Box<dyn WorkerIo>,
    /// Process.
    pub process: Box<dyn WorkerProcess>,
}

impl core::fmt::Debug for SpawnedWorker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpawnedWorker").field("pid", &self.process.pid()).finish_non_exhaustive()
    }
}

/// Échec du lancement (code machine pour le journal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchError(pub &'static str);

/// Lanceur de workers (implémenté par L06 pour le vrai bac à sable).
pub trait WorkerLauncher: Send + Sync + 'static {
    /// Lance un worker pour `spec` et rend son pipe et son contrôle. Le superviseur envoie
    /// ensuite `init`, attend `ready`, envoie les clés puis `start` (06 §8).
    fn spawn(&self, spec: WorkerSpec) -> BoxFuture<'_, Result<SpawnedWorker, LaunchError>>;

    /// Nom du lanceur (journal, dashboard).
    fn name(&self) -> &'static str;

    /// Le lanceur ajoute-t-il lui-même la clé du fournisseur LLM aux appels du worker (mandataire,
    /// D1) ? Si oui, `init` ne transmet **aucune** clé LLM au worker.
    fn injects_llm_credentials(&self) -> bool {
        false
    }

    /// Outils web du lanceur (proxy `web` configuré), `None` : aucun outil web.
    fn web_tools(&self) -> Option<WebTools> {
        None
    }

    /// `feature.revoked` (`web_access`) : ferme le socket `web` des workers de `user_id`.
    fn revoke_web(&self, _user_id: &str) {}

    /// Relais `cdn` configuré (`[cdn] base_url`) : les workers lancés avec une route LLM y ont un socket.
    fn cdn_relay(&self) -> bool {
        false
    }

    /// Délégation de `user_id` révoquée ou remplacée : ferme le socket `cdn` de ses workers.
    fn revoke_cdn(&self, _user_id: &str) {}
}

/// Bouchon de L05 : le worker de `synco-ai-runtime-worker` dans une tâche, sans isolation.
#[derive(Debug, Default, Clone, Copy)]
pub struct InProcessStubLauncher;

struct StubProcess {
    task: Option<tokio::task::JoinHandle<()>>,
}

impl WorkerProcess for StubProcess {
    fn kill(&mut self) {
        if let Some(t) = &self.task {
            t.abort();
        }
    }

    fn wait(&mut self) -> BoxFuture<'_, WorkerExit> {
        Box::pin(async move {
            match self.task.take() {
                Some(t) => match t.await {
                    Ok(()) => WorkerExit::Exited(0),
                    Err(e) if e.is_cancelled() => WorkerExit::Signaled(9),
                    Err(_) => WorkerExit::Unknown,
                },
                None => WorkerExit::Unknown,
            }
        })
    }

    fn usage(&self) -> Option<ResourceUsage> {
        None
    }

    fn pid(&self) -> Option<u32> {
        None
    }
}

impl WorkerLauncher for InProcessStubLauncher {
    fn spawn(&self, _spec: WorkerSpec) -> BoxFuture<'_, Result<SpawnedWorker, LaunchError>> {
        Box::pin(async move {
            let (ours, theirs) = tokio::io::duplex(2 * 1024 * 1024);
            let task = tokio::spawn(async move {
                if let Err(e) = synco_ai_runtime_worker::stub::run(theirs).await {
                    tracing::debug!(code = %e, "bouchon de worker terminé sur erreur");
                }
            });
            Ok(SpawnedWorker { io: Box::new(ours), process: Box::new(StubProcess { task: Some(task) }) })
        })
    }

    fn name(&self) -> &'static str {
        "in-process-stub"
    }
}
