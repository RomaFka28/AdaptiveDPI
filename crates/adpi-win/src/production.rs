//! Production composition root for the WinDivert data path.
//!
//! One [DataPath] owns exactly one loaded WinDivert module, one adapter handle
//! and one packet thread. Startup runs in the order loader -> adapter ->
//! pipeline: the module is validated and loaded first, the adapter opens the
//! handle from the loaded function table second, and the runtime policy and
//! packet thread are created last.
//!
//! # Module lifetime
//!
//! [LoadedWinDivert::binding] is unsafe and returns a Copy table of code
//! pointers. Those pointers become invalid as soon as [LoadedWinDivert] is
//! dropped, so this module keeps the loader in [DataPath] for the whole adapter
//! lifetime and releases it only after the adapter is closed and the packet
//! thread is joined. [DataPath] stores the loader and the thread in Options so
//! [DataPath::stop] can drop and join them in that order; a Drop impl routes
//! every implicit teardown through the same path. If closing the handle fails
//! (CloseOutcome::Failed, the driver did not leave recv within the fail-open
//! budget), the loader and the thread are deliberately leaked: a late recv must
//! never jump into an unloaded module, and docs/spec.md requires the service to
//! terminate the process in that state.
//!
//! # Fail-open
//!
//! The pipeline already sends the original packet when classification, policy
//! or a strategy fails, and it never retries a partial delivery. The packet
//! loop treats a source error as the end of capture: it closes the handle, which
//! returns every pending packet to the network and restores the ordinary direct
//! path. A sink error is already accounted for by the pipeline (one fallback
//! attempt, no duplicates); the loop keeps running because the adapter closes
//! the handle itself when send failures become systematic.
//!
//! # Fatal close
//!
//! The first close outcome is sticky and is recorded by whichever side closes
//! first, stop or the packet thread. [CloseOutcome::Failed] means recv did not
//! leave the driver within the fail-open budget and captured packets may be
//! lost. That state is exposed through [DataPath::is_failed] and
//! [DataPath::close_outcome] (and the same methods on [DataPathControl]);
//! pause and resume return [DataPathError::CloseFailed] instead of the normal
//! [DataPathError::Stopped]. The loader and the packet thread stay alive on
//! purpose, so the module is never released under a live call; the caller must
//! terminate the process (docs/spec.md 6.3).
//!
//! # Pause and resume
//!
//! [DataPath::pause] sets the pipeline maintenance mode through an atomic flag
//! that the packet thread reads before the next run_next cycle. It does not
//! close or drain the driver queue and it does not inject packets: packets that
//! are already captured are still returned to the network through the same
//! handle, and after the pause is applied every packet goes direct unchanged.
//! A recv that is already blocked in the driver can still process one packet in
//! the previous mode; the state transition itself is immediate and observable.
//! [DataPath::resume] clears the flag without reopening the handle or dropping
//! flow state.
//!
//! # Testability
//!
//! [start_with_factory] accepts a [DataPathFactory], so tests inject a fake
//! loader, adapter and source/sink pair. The crate never opens a real handle in
//! unit tests and never loads a vendor DLL there.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use adpi_config::{
    ConfigBundle, DomainRule, RuleAction, ServiceConfig, StrategyConfig, SystemClock,
};
use adpi_core::resolver::InMemoryResolver;
use adpi_core::selection::{SelectionPolicy, SelectorController};
use adpi_core::{
    BreakerConfig, Metrics, PacketSink, PacketSource, Pipeline, PipelineConfig, PipelineError,
    PipelineStep,
};
use adpi_model::{DomainName, StrategyId};
use adpi_strategies::Strategy;

use crate::divert::{
    AdapterStats, CloseOutcome, DivertError, WindowsPacketSink, WindowsPacketSource,
};
use crate::metrics::LocalMetrics;
use crate::windivert_loader::{load_from_install_root, LoadedWinDivert, LoaderError};

/// Name of the packet thread, visible in a crash dump and a debugger.
pub const PACKET_THREAD_NAME: &str = "adpi-datapath";

/// Caller-supplied production data path inputs.
///
/// The install root is the directory that contains WinDivert.dll and
/// WinDivert64.sys. It is a caller decision, not a configuration value: the
/// loader validates it as a trust anchor and the configuration schema has no
/// field for it.
#[derive(Clone, Debug)]
pub struct DataPathConfig {
    /// Validated configuration used for the filter, policy and strategies.
    pub config: ConfigBundle,
    /// Directory that contains the official WinDivert DLL and driver.
    pub install_root: PathBuf,
}

/// Why the production data path could not start or could not change state.
#[derive(Debug)]
pub enum DataPathError {
    /// The loader rejected the install root, the DLL or the driver version.
    Loader(LoaderError),
    /// WinDivertOpen or the handle parameter setup failed.
    Adapter(DivertError),
    /// The configuration cannot be turned into a runtime policy.
    ///
    /// The message names the offending strategy, parameter or rule, so an
    /// operator can fix the configuration instead of guessing.
    Policy(String),
    /// The packet thread could not be spawned.
    Thread(io::Error),
    /// Closing the handle failed and the data path is fatally degraded.
    ///
    /// The driver did not leave recv within the fail-open budget, so captured
    /// packets may still be held and the module may still be in use. The
    /// composition keeps the loader and the packet thread alive on purpose; the
    /// caller must terminate the process (docs/spec.md 6.3).
    CloseFailed,
    /// The data path is already stopped; pause and resume are refused.
    Stopped,
}

impl fmt::Display for DataPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Loader(error) => write!(f, "WinDivert loader failed: {error}"),
            Self::Adapter(error) => write!(f, "WinDivert adapter failed: {error}"),
            Self::Policy(message) => write!(f, "runtime policy is invalid: {message}"),
            Self::Thread(error) => write!(f, "packet thread could not start: {error}"),
            Self::CloseFailed => {
                f.write_str("the WinDivert handle failed to close; the process must terminate")
            }
            Self::Stopped => f.write_str("the data path is stopped"),
        }
    }
}

impl std::error::Error for DataPathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Loader(error) => Some(error),
            Self::Adapter(error) => Some(error),
            Self::Thread(error) => Some(error),
            Self::Policy(_) | Self::CloseFailed | Self::Stopped => None,
        }
    }
}

/// Immutable runtime policy built from a configuration bundle.
///
/// It is the exact snapshot the data path starts with: the pipeline settings,
/// the selector policy and the per-domain strategy candidates. Task 5 replaces
/// this snapshot at runtime through the control plane.
#[derive(Clone, Debug)]
pub struct RuntimePolicy {
    /// Flow table, handshake budget and strategy registry for the pipeline.
    pub pipeline: PipelineConfig,
    /// Hysteresis, dwell time, switch budget and breaker thresholds.
    pub selection: SelectionPolicy,
    /// Exact allowlisted domain -> enabled strategy candidates.
    ///
    /// A domain that is absent here has no candidates, and the selector returns
    /// Direct for it, which is the allowlist behaviour without a second matcher.
    pub candidates: BTreeMap<DomainName, Vec<StrategyId>>,
    /// Human-readable notes about rules that cannot be represented safely.
    ///
    /// Such rules never widen capture or transformation; they only keep the
    /// affected domain direct.
    pub skipped_rules: Vec<String>,
}

/// Minimal loader contract needed by the composition root.
///
/// The blanket implementation for [LoadedWinDivert] forwards to its unsafe
/// accessor; a fake implements it without any Win32 call. The trait method is
/// unsafe for the same reason as the accessor: the returned table may only be
/// used while the loader is alive.
pub trait DataPathLoader {
    /// Returns the resolved WinDivert function table.
    ///
    /// # Safety
    ///
    /// Every use of the returned table must end before this loader is dropped,
    /// because dropping it releases the module that owns the code pointers.
    unsafe fn binding(&self) -> crate::divert::WinDivertBinding;
}

impl DataPathLoader for LoadedWinDivert {
    unsafe fn binding(&self) -> crate::divert::WinDivertBinding {
        // SAFETY: the caller promises to keep this loader alive for the whole
        // adapter lifetime; the composition root does exactly that.
        unsafe { LoadedWinDivert::binding(self) }
    }
}

/// Closable adapter handle shared by the control surface and the packet thread.
///
/// Closing must be idempotent and must wake a packet thread that is blocked in
/// recv, exactly like the WinDivert adapter's close contract.
pub trait AdapterHandle: fmt::Debug + Send + Sync {
    /// Closes the handle and reinjects everything that is still pending.
    fn close(&self) -> CloseOutcome;

    /// Returns true while the handle still accepts and returns packets.
    fn is_open(&self) -> bool;

    /// Returns the final adapter counters, when the adapter exposes them.
    ///
    /// The composition root publishes them once, after the successful close,
    /// so the process metrics show real losses instead of disappearing with
    /// the handle.
    fn stats(&self) -> Option<AdapterStats> {
        None
    }
}

/// One opened adapter: the packet ports plus the close handle they share.
pub struct OpenedAdapter<Source, Sink> {
    /// Packet source consumed by the pipeline on the packet thread.
    pub source: Source,
    /// Packet sink used for both direct forwarding and injected packets.
    pub sink: Sink,
    /// Handle used by stop and by the packet thread to close and reinject.
    pub handle: Arc<dyn AdapterHandle>,
}

/// Startup hooks that the composition root drives in order.
///
/// The production implementation is [WindowsDataPathFactory]; tests implement
/// it with fakes so no module is loaded and no handle is opened.
pub trait DataPathFactory {
    /// Loader value whose lifetime the composition root owns.
    type Loader: DataPathLoader;
    /// Packet source used by the real pipeline.
    type Source: PacketSource + Send + 'static;
    /// Packet sink used by the real pipeline.
    type Sink: PacketSink + Send + 'static;

    /// Runs the loader stage.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::Loader] when the install root, the DLL or the
    /// driver version is rejected.
    fn load(&self, install_root: &Path) -> Result<Self::Loader, DataPathError>;

    /// Runs the adapter stage against a live loader.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::Adapter] when the handle cannot be opened or
    /// configured. The loader stays owned by the caller and is dropped after
    /// this error.
    fn open(
        &self,
        loader: &Self::Loader,
        config: &DataPathConfig,
        metrics: &LocalMetrics,
    ) -> Result<OpenedAdapter<Self::Source, Self::Sink>, DataPathError>;

    /// Runs the pipeline job on a new thread.
    ///
    /// The default spawns a named std thread. Tests override it to force a
    /// spawn failure or to hold the job until the test has changed state; the
    /// composition root treats an error exactly like a real spawn failure.
    ///
    /// # Errors
    ///
    /// Propagates the operating-system thread creation error.
    fn spawn(&self, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
        std::thread::Builder::new()
            .name(PACKET_THREAD_NAME.to_owned())
            .spawn(job)
    }
}

/// Shared state between [DataPath] and the packet thread.
#[derive(Debug)]
struct DataPathState {
    handle: Arc<dyn AdapterHandle>,
    metrics: LocalMetrics,
    paused: AtomicBool,
    stopping: AtomicBool,
    /// Serializes the actual close call without blocking outcome readers.
    close_gate: Mutex<()>,
    /// First close outcome. Sticky and never replaced by a later close.
    outcome: Mutex<Option<CloseOutcome>>,
}

impl DataPathState {
    fn new(handle: Arc<dyn AdapterHandle>, metrics: LocalMetrics) -> Self {
        Self {
            handle,
            metrics,
            paused: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            close_gate: Mutex::new(()),
            outcome: Mutex::new(None),
        }
    }

    fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    fn mark_stopping(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }

    /// Closes the adapter exactly once and keeps the first outcome.
    ///
    /// The outcome is sticky: a later close never replaces a Failed result with
    /// AlreadyClosed, because stop has to decide whether the module may be
    /// released from the first, real answer. Any thread may be the first
    /// closer, including the packet loop on a source error.
    fn close(&self) -> CloseOutcome {
        let _gate = self
            .close_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(sticky) = self.close_outcome() {
            return sticky;
        }
        let closed = self.handle.close();
        *self
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(closed);
        if let Some(stats) = self.handle.stats() {
            for (name, value) in stats.adapter_metrics() {
                if value != 0 {
                    self.metrics.increment(name, value);
                }
            }
        }
        closed
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        *self
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_failed(&self) -> bool {
        self.close_outcome().is_some_and(CloseOutcome::is_failed)
    }
}

/// Pause and stop surface shared with the service lifecycle.
///
/// A clone is cheap and refers to the same state. Closing through this handle
/// does not join the packet thread; the owning [DataPath] does that in
/// [DataPath::stop].
#[derive(Clone, Debug)]
pub struct DataPathControl {
    state: Arc<DataPathState>,
}

impl DataPathControl {
    /// Puts the packet pipeline into maintenance direct mode.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::CloseFailed] when an earlier close failed: that
    /// state is fatal and the caller must terminate the process.
    /// Returns [DataPathError::Stopped] when the data path already stopped
    /// normally.
    pub fn pause(&self) -> Result<(), DataPathError> {
        if self.state.is_failed() {
            return Err(DataPathError::CloseFailed);
        }
        if self.state.is_stopping() {
            return Err(DataPathError::Stopped);
        }
        self.state.paused.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Leaves maintenance direct mode.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::CloseFailed] when an earlier close failed: that
    /// state is fatal and the caller must terminate the process.
    /// Returns [DataPathError::Stopped] when the data path already stopped
    /// normally.
    pub fn resume(&self) -> Result<(), DataPathError> {
        if self.state.is_failed() {
            return Err(DataPathError::CloseFailed);
        }
        if self.state.is_stopping() {
            return Err(DataPathError::Stopped);
        }
        self.state.paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Returns the current maintenance mode flag.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.state.is_paused()
    }

    /// Returns true once stop has begun or the packet loop has ended.
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.state.is_stopping()
    }

    /// Returns true when the handle close failed and the process must terminate.
    ///
    /// This is the sticky fatal signal for Task 4: once true it never goes back
    /// to false, even when stop is called again or a later close call is
    /// short-circuited by the stored outcome.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.state.is_failed()
    }

    /// Returns the first close outcome, or None while the handle is still open.
    ///
    /// [CloseOutcome::Failed] means captured packets may be lost and the module
    /// may still be in use; the service must stop or terminate. The value is
    /// sticky and is written by whichever side closes first: stop or the
    /// packet thread.
    #[must_use]
    pub fn close_outcome(&self) -> Option<CloseOutcome> {
        self.state.close_outcome()
    }

    /// Returns true while the adapter handle accepts packets.
    ///
    /// After a failed close this is false even though the module is still
    /// loaded: check [DataPathControl::is_failed] to tell a fatal close from a
    /// normal stop.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.state.handle.is_open()
    }

    /// Closes the adapter handle without joining the packet thread.
    ///
    /// Idempotent and sticky: the first outcome is returned by every later call
    /// and a Failed result is never replaced by AlreadyClosed. A service that
    /// owns the thread through [DataPath] should use [DataPath::stop] instead,
    /// which also joins and releases the loader.
    pub fn close(&self) -> CloseOutcome {
        self.state.close()
    }
}

/// A running production data path.
///
/// The field order is the release order: the control surface and its adapter
/// handle come first, then the loader, then the thread handle. [DataPath::stop]
/// is the only path that drops the loader, and it does so after closing the
/// adapter and joining the thread.
pub struct DataPath<L = LoadedWinDivert> {
    control: DataPathControl,
    handle: Option<L>,
    thread: Option<JoinHandle<()>>,
}

impl<L> fmt::Debug for DataPath<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataPath")
            .field("control", &self.control)
            .field("loader_alive", &self.handle.is_some())
            .field("thread_alive", &self.thread.is_some())
            .finish()
    }
}

impl<L> DataPath<L> {
    /// Returns a clone of the shared control surface.
    #[must_use]
    pub fn control(&self) -> DataPathControl {
        self.control.clone()
    }

    /// Returns true while the pipeline is in maintenance direct mode.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.control.is_paused()
    }

    /// Returns true when the handle close failed and the process must terminate.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.control.is_failed()
    }

    /// Returns the sticky first close outcome, or None while still open.
    #[must_use]
    pub fn close_outcome(&self) -> Option<CloseOutcome> {
        self.control.close_outcome()
    }

    /// Puts the packet pipeline into maintenance direct mode.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::Stopped] after [DataPath::stop].
    pub fn pause(&self) -> Result<(), DataPathError> {
        self.control.pause()
    }

    /// Leaves maintenance direct mode.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::Stopped] after [DataPath::stop].
    pub fn resume(&self) -> Result<(), DataPathError> {
        self.control.resume()
    }

    /// Stops capture, joins the packet thread and releases the loader.
    ///
    /// Idempotent. The handle is closed first (which wakes a blocked recv and
    /// reinjects pending packets), then the thread is joined, then the module
    /// reference is released.
    ///
    /// If the sticky close outcome is [CloseOutcome::Failed], the loader and the
    /// thread are leaked on purpose and the data path stays in the fatal state
    /// reported by [DataPath::is_failed] and [DataPath::close_outcome]. Recv may
    /// still be inside the module, so releasing it would be undefined; the
    /// caller must terminate the process (docs/spec.md 6.3). A later stop never
    /// frees the module, even if its own close call would return AlreadyClosed.
    pub fn stop(&mut self) {
        self.control.state.mark_stopping();
        let outcome = self.control.close();
        if outcome.is_failed() || self.control.is_failed() {
            if let Some(loader) = self.handle.take() {
                std::mem::forget(loader);
            }
            if let Some(thread) = self.thread.take() {
                std::mem::forget(thread);
            }
            return;
        }
        if self.handle.is_none() && self.thread.is_none() {
            return;
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        drop(self.handle.take());
    }
}

impl<L> Drop for DataPath<L> {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts the production WinDivert data path from the official install root.
///
/// # Errors
///
/// Returns [DataPathError::Loader] when the install root or driver is rejected,
/// [DataPathError::Adapter] when the handle cannot be opened, and
/// [DataPathError::Policy] when the configuration cannot become a runtime
/// policy. Every error path leaves no thread and no open adapter behind.
pub fn start(config: DataPathConfig, metrics: LocalMetrics) -> Result<DataPath, DataPathError> {
    start_with_factory(&WindowsDataPathFactory, config, metrics)
}

/// Starts the data path with an injected loader/adapter factory.
///
/// This is the test seam: production callers use [start] and the WinDivert
/// factory, while tests pass fakes that never touch a module or a driver.
///
/// # Errors
///
/// Same as [start], plus [DataPathError::Thread] when the packet thread cannot
/// be spawned.
pub fn start_with_factory<F>(
    factory: &F,
    config: DataPathConfig,
    metrics: LocalMetrics,
) -> Result<DataPath<F::Loader>, DataPathError>
where
    F: DataPathFactory,
{
    let loader = factory.load(&config.install_root)?;
    let opened = factory.open(&loader, &config, &metrics)?;
    let policy = match build_runtime_policy(&config.config) {
        Ok(policy) => policy,
        Err(error) => {
            let _ = opened.handle.close();
            return Err(error);
        }
    };
    let RuntimePolicy {
        pipeline,
        selection,
        candidates,
        ..
    } = policy;
    let state = Arc::new(DataPathState::new(
        Arc::clone(&opened.handle),
        metrics.clone(),
    ));
    let control = DataPathControl {
        state: Arc::clone(&state),
    };
    let OpenedAdapter {
        source,
        sink,
        handle: _,
    } = opened;
    let shutdown = Arc::clone(&state);
    let job: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
        let mut pipeline = Pipeline::new(
            pipeline,
            source,
            sink,
            SystemClock::new(),
            metrics,
            InMemoryResolver::new(),
        )
        .with_controller(SelectorController::new(selection, candidates));
        run_packet_loop(&mut pipeline, &state);
    });
    let spawned = factory.spawn(job);
    match spawned {
        Ok(thread) => Ok(DataPath {
            control,
            handle: Some(loader),
            thread: Some(thread),
        }),
        Err(error) => {
            let _ = shutdown.close();
            Err(DataPathError::Thread(error))
        }
    }
}

/// Body of the packet thread.
fn run_packet_loop<Source, Sink>(
    pipeline: &mut Pipeline<
        Source,
        Sink,
        SystemClock,
        LocalMetrics,
        InMemoryResolver,
        SelectorController,
    >,
    state: &DataPathState,
) where
    Source: PacketSource,
    Sink: PacketSink,
{
    loop {
        if state.is_stopping() {
            break;
        }
        if state.is_paused() {
            pipeline.pause();
        } else {
            pipeline.resume();
        }
        match pipeline.run_next() {
            Ok(PipelineStep::Shutdown) => break,
            Ok(_) => {}
            // Capture failed: nothing else can be read from the driver, so the
            // handle is closed below and the ordinary direct path resumes.
            Err(PipelineError::Source(_)) => break,
            // The pipeline already tried the original once and does not retry a
            // partial delivery; the adapter closes the handle itself when send
            // failures become systematic.
            Err(PipelineError::Sink { .. } | PipelineError::SinkPanic { .. }) => {}
        }
    }
    pipeline.shutdown();
    // Record the close outcome in the sticky state: the packet thread may be
    // the first closer on a source error, and stop must see the same answer.
    state.close();
    state.mark_stopping();
}

/// Builds the runtime policy snapshot from a validated bundle.
///
/// Only enabled strategies are constructed. A strategy id this build cannot
/// implement, a missing parameter or an out-of-range value is a clear
/// [DataPathError::Policy] error: silently dropping a strategy would change
/// traffic without telling the operator. Domain rules that cannot be expressed
/// as an exact allowlist entry are recorded in [RuntimePolicy::skipped_rules]
/// and stay direct, which never widens capture or transformation.
///
/// # Errors
///
/// Returns [DataPathError::Policy] when an enabled strategy cannot be built.
pub fn build_runtime_policy(bundle: &ConfigBundle) -> Result<RuntimePolicy, DataPathError> {
    let service = &bundle.service;
    let strategies = build_strategy_registry(&bundle.strategies)?;
    let mut skipped_rules = Vec::new();
    let candidates = build_candidates(&bundle.domains, &strategies, &mut skipped_rules);
    Ok(RuntimePolicy {
        pipeline: PipelineConfig {
            // The only pipeline field with an exact configuration counterpart.
            // Flow capacity and TTL keep their documented defaults: queue
            // capacity and queue wait are driver-queue limits, not flow-table
            // limits, and mapping them here would silently change semantics.
            handshake_budget: Duration::from_micros(service.limits.handshake_budget_micros),
            strategies,
            ..PipelineConfig::default()
        },
        selection: selection_policy(service),
        candidates,
        skipped_rules,
    })
}

/// Maps the validated service limits onto the selector policy.
fn selection_policy(service: &ServiceConfig) -> SelectionPolicy {
    SelectionPolicy {
        min_dwell: Duration::from_secs(service.limits.min_dwell_seconds),
        max_switches_per_domain_per_hour: service.limits.max_switches_per_domain_per_hour,
        breaker: BreakerConfig {
            failures: service.breaker.failures,
            window: Duration::from_secs(service.breaker.window_seconds),
            cooldown: Duration::from_secs(service.breaker.cooldown_seconds),
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    }
}

/// Builds every enabled strategy and keeps the pipeline non-empty.
fn build_strategy_registry(configs: &[StrategyConfig]) -> Result<Vec<Strategy>, DataPathError> {
    let mut strategies = Vec::new();
    for config in configs.iter().filter(|config| config.enabled) {
        strategies.push(build_strategy(config)?);
    }
    if strategies.is_empty() {
        strategies.push(Strategy::direct());
    }
    Ok(strategies)
}

/// Constructs one strategy from its profile parameters.
fn build_strategy(config: &StrategyConfig) -> Result<Strategy, DataPathError> {
    match config.id.as_str() {
        "tls_split" => {
            let offset = usize_parameter(config, "split_offset")?;
            Strategy::tls_record_split(config.id.clone(), offset)
                .map_err(|error| profile_error(config, error))
        }
        "http_host_split" => {
            let offset = usize_parameter(config, "split_offset")?;
            Strategy::tcp_split(config.id.clone(), offset)
                .map_err(|error| profile_error(config, error))
        }
        "tls_fake_sni" => {
            let host = domain_parameter(config, "fake_host")?;
            let ttl = u8_parameter(config, "ttl")?;
            Strategy::fake_tls(config.id.clone(), host, ttl)
                .map_err(|error| profile_error(config, error))
        }
        "direct" => Ok(Strategy::direct()),
        other => Err(policy_error(format!(
            "strategy {other} is enabled in strategies.toml but this build has no implementation for it"
        ))),
    }
}

fn profile_error(config: &StrategyConfig, error: adpi_strategies::ProfileError) -> DataPathError {
    policy_error(format!("strategy {} is invalid: {error}", config.id))
}

fn policy_error(message: impl Into<String>) -> DataPathError {
    DataPathError::Policy(message.into())
}

fn integer_parameter(config: &StrategyConfig, name: &str) -> Result<u64, DataPathError> {
    let Some(value) = config.parameters.get(name) else {
        return Err(policy_error(format!(
            "strategy {} is missing the required parameter {name}",
            config.id
        )));
    };
    let Some(number) = value.as_integer() else {
        return Err(policy_error(format!(
            "strategy {} parameter {name} must be an integer",
            config.id
        )));
    };
    u64::try_from(number).map_err(|_| {
        policy_error(format!(
            "strategy {} parameter {name} must not be negative",
            config.id
        ))
    })
}

fn usize_parameter(config: &StrategyConfig, name: &str) -> Result<usize, DataPathError> {
    let value = integer_parameter(config, name)?;
    usize::try_from(value).map_err(|_| {
        policy_error(format!(
            "strategy {} parameter {name} does not fit the platform size",
            config.id
        ))
    })
}

fn u8_parameter(config: &StrategyConfig, name: &str) -> Result<u8, DataPathError> {
    let value = integer_parameter(config, name)?;
    u8::try_from(value).map_err(|_| {
        policy_error(format!(
            "strategy {} parameter {name} is larger than 255",
            config.id
        ))
    })
}

fn domain_parameter(config: &StrategyConfig, name: &str) -> Result<DomainName, DataPathError> {
    let Some(value) = config.parameters.get(name) else {
        return Err(policy_error(format!(
            "strategy {} is missing the required parameter {name}",
            config.id
        )));
    };
    let Some(text) = value.as_str() else {
        return Err(policy_error(format!(
            "strategy {} parameter {name} must be a domain string",
            config.id
        )));
    };
    DomainName::parse(text).map_err(|error| {
        policy_error(format!(
            "strategy {} parameter {name} is not a valid domain: {error}",
            config.id
        ))
    })
}

/// Turns exact allow rules into the selector candidate map.
///
/// The allow stage keeps only exact patterns the selector can look up; a
/// wildcard allow is recorded in the diagnostics and stays direct, because
/// expanding it would silently widen transformation. Each allow rule is
/// evaluated through [DomainRule::matches], so the rule's own exclusions also
/// remove a candidate.
///
/// Every exclude rule - exact or wildcard - is then applied to the collected
/// exact domains through the same [DomainRule::matches] semantics. Exclusions
/// always win over allow rules, independent of file order: transforming a
/// domain the operator excluded would violate the allowlist boundary.
fn build_candidates(
    rules: &[DomainRule],
    strategies: &[Strategy],
    skipped: &mut Vec<String>,
) -> BTreeMap<DomainName, Vec<StrategyId>> {
    let mut candidates = BTreeMap::new();
    for rule in rules.iter().filter(|rule| rule.action == RuleAction::Allow) {
        let Some(domain) = exact_domain(&rule.pattern) else {
            skipped.push(format!(
                "{}: wildcard allow rules are not represented by the exact-domain selector; the affected traffic stays direct",
                rule.pattern
            ));
            continue;
        };
        if !rule.matches(&domain) {
            skipped.push(format!(
                "{}: the allowed domain is removed by the rule exclusions; it stays direct",
                rule.pattern
            ));
            continue;
        }
        let mut enabled = Vec::new();
        for candidate in &rule.strategy_candidates {
            if strategies.iter().any(|strategy| strategy.id == *candidate) {
                if !enabled.contains(candidate) {
                    enabled.push(candidate.clone());
                }
            } else {
                skipped.push(format!(
                    "{}: candidate {} is not an enabled strategy; it is not selectable",
                    rule.pattern, candidate
                ));
            }
        }
        if enabled.is_empty() {
            skipped.push(format!(
                "{}: allow rule has no enabled strategy candidate; the domain stays direct",
                rule.pattern
            ));
            candidates.remove(&domain);
        } else {
            candidates.insert(domain, enabled);
        }
    }

    for rule in rules
        .iter()
        .filter(|rule| rule.action == RuleAction::Exclude)
    {
        candidates.retain(|domain, _| !rule.matches(domain));
    }
    candidates
}

fn exact_domain(pattern: &str) -> Option<DomainName> {
    if pattern.starts_with("*.") {
        return None;
    }
    DomainName::parse(pattern).ok()
}

/// Production factory: the real loader and the real WinDivert adapter.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsDataPathFactory;

impl DataPathFactory for WindowsDataPathFactory {
    type Loader = LoadedWinDivert;
    type Source = WindowsPacketSource;
    type Sink = WindowsPacketSink;

    fn load(&self, install_root: &Path) -> Result<Self::Loader, DataPathError> {
        load_from_install_root(install_root).map_err(DataPathError::Loader)
    }

    fn open(
        &self,
        loader: &Self::Loader,
        config: &DataPathConfig,
        metrics: &LocalMetrics,
    ) -> Result<OpenedAdapter<Self::Source, Self::Sink>, DataPathError> {
        // SAFETY: the caller of DataPathLoader::binding (this factory) is only
        // invoked from start_with_factory, which keeps the loader in DataPath
        // for the whole adapter lifetime and closes the adapter before it
        // releases the loader.
        let table = unsafe { DataPathLoader::binding(loader) };
        let sink_metrics: Arc<dyn Metrics + Send + Sync> = Arc::new(metrics.clone());
        let source =
            WindowsPacketSource::open_with_metrics(table, &config.config.service, sink_metrics)
                .map_err(DataPathError::Adapter)?;
        let sink = source.sink();
        let handle: Arc<dyn AdapterHandle> = Arc::new(SinkAdapter {
            sink: source.sink(),
        });
        Ok(OpenedAdapter {
            source,
            sink,
            handle,
        })
    }
}

/// Close handle backed by the adapter sink that shares the source handle.
#[derive(Debug)]
struct SinkAdapter {
    sink: WindowsPacketSink,
}

impl AdapterHandle for SinkAdapter {
    fn close(&self) -> CloseOutcome {
        self.sink.try_close()
    }

    fn is_open(&self) -> bool {
        self.sink.is_open()
    }

    fn stats(&self) -> Option<AdapterStats> {
        Some(self.sink.stats())
    }
}

#[cfg(test)]
mod tests {
    use super::{exact_domain, selection_policy};
    use adpi_config::ServiceConfig;

    #[test]
    fn wildcard_patterns_are_not_exact_domains() {
        assert!(exact_domain("*.example.com").is_none());
        assert!(exact_domain("example.com").is_some());
        assert!(exact_domain("Example.COM.").is_some());
    }

    #[test]
    fn selection_policy_uses_the_breaker_limits() {
        let mut service = ServiceConfig::default();
        service.limits.min_dwell_seconds = 5;
        service.limits.max_switches_per_domain_per_hour = 3;
        service.breaker.failures = 4;
        service.breaker.window_seconds = 11;
        service.breaker.cooldown_seconds = 13;

        let policy = selection_policy(&service);

        assert_eq!(policy.min_dwell, std::time::Duration::from_secs(5));
        assert_eq!(policy.max_switches_per_domain_per_hour, 3);
        assert_eq!(policy.breaker.failures, 4);
        assert_eq!(policy.breaker.window, std::time::Duration::from_secs(11));
        assert_eq!(policy.breaker.cooldown, std::time::Duration::from_secs(13));
    }
}
