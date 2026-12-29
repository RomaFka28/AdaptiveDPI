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
//! or a strategy fails, and it never retries a partial delivery. Source errors
//! follow the [RecoverableSourceError] contract: Overloaded and a single Recv
//! failure keep the loop reading (the adapter watchdog closes the handle after
//! a sustained series), while a terminal error ends capture. Ending capture
//! closes the handle, which returns every pending packet to the network and
//! restores the ordinary direct path; it is not a kill switch because a
//! recoverable error never reaches that branch. A sink error is already
//! accounted for by the pipeline (one fallback attempt, no duplicates); the
//! loop keeps running because the adapter closes the handle itself when send
//! failures become systematic.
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
//! The first close that reports [CloseOutcome::AlreadyClosed] without a prior
//! outcome means the adapter closed the handle outside DataPathState (for
//! example its watchdog did). That is a sticky self-close: [DataPathControl::is_self_closed]
//! and [DataPathControl::is_failed] both report the failed component. The
//! service may attempt recovery once after a confirmed native release and
//! packet-thread exit via [DataPath::restart_after_failure]. A normal close exposes
//! [DataPathControl::is_closing] while `is_open` is already false but the
//! outcome is not recorded yet; status must not call that window fatal.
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
//! # Resolver
//!
//! The composition installs a [SharedDnsCache] as the pipeline resolver. The
//! cache starts empty: no DNS query is sent and no system resolver is read, so
//! a packet whose domain was not classified from its own handshake stays
//! direct until the control plane publishes a fresh observation. Every
//! observation is TTL-bounded; an unresolved or IP-literal flow never becomes
//! transformed traffic.
//!
//! # Periodic maintenance
//!
//! The packet loop runs a bounded maintenance pass before each blocking recv.
//! It scans expired handshake pins and abandoned ClientHello reassemblies at
//! most once per [`HANDSHAKE_PRUNE_INTERVAL`], so a busy loop cannot turn the
//! scan into per-packet work. The pass is inside the loop's panic guard: a
//! panic there is a fatal data-path state, exactly like a panic in run_next.
//! A thread blocked in recv cannot tick; the first packet after idleness or
//! shutdown applies the accounting, and every abandoned reassembly is counted
//! exactly once by removing it before the increment.
//!
//! # Packet-loop panic
//!
//! The packet loop catches a panic from pause/resume or run_next. A panic is a
//! fatal data path state: the handle is closed in cleanup, the fatal flag is
//! set so [DataPath::is_failed] reports it, and stop then releases the loader
//! normally (the panic unwound the thread, so recv is not in flight). Cleanup
//! is guarded by its own catch_unwind so a second panic cannot skip the close.
//!
//! # Testability
//!
//! [start_with_factory] accepts a [DataPathFactory], so tests inject a fake
//! loader, adapter and source/sink pair. The crate never opens a real handle in
//! unit tests and never loads a vendor DLL there.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::service::{ObservationAction, ObservationInterrupt};
use adpi_config::{
    quic_capture_enabled, voice_capture_enabled, ConfigBundle, DomainRule, QuicMode, RuleAction,
    ServiceConfig, StrategyConfig, StrategyStep, SystemClock,
};
use adpi_core::learned::LearnedSeed;
use adpi_core::rules::{DomainExclusion, RuleCandidates, RuleIndex};
use adpi_core::selection::{
    SelectionPolicy, SelectionRuntime, SelectionStatus, SelectorController, MAX_TEST_OVERRIDE_TTL,
    MIN_TEST_OVERRIDE_TTL,
};
use adpi_core::{
    BreakerConfig, Clock, Metrics, PacketSink, PacketSource, Pipeline, PipelineConfig,
    PipelineError, PipelineStep, QuicAction, QuicPipelineConfig, DEFAULT_FLOW_TTL,
    DEFAULT_MAX_SWITCHES_PER_HOUR, DEFAULT_MIN_DWELL, MAX_PROBES_PER_DOMAIN_PER_HOUR,
};
use adpi_model::{DomainName, Ipv4Cidr, StrategyId};
use adpi_strategies::{
    CompositeProfile, FakeTlsOptions, FakeTlsProfile, QuicFakeProfile, Strategy, StrategyProfile,
    TlsRecordSplitProfile, TlsSplitPosition, VoiceFakeProfile,
};

use crate::audit::{AuditController, RollingFileLog, DEFAULT_MAX_LOG_BYTES};
use crate::divert::{
    AdapterStats, CloseOutcome, DivertError, WindowsPacketSink, WindowsPacketSource,
};
use crate::dns_cache::{SharedDnsCache, DEFAULT_TTL_MS};
use crate::eventlog::{EventLevel, EventLogError, EventLogSink, WindowsEventLog};
use crate::metrics::LocalMetrics;
use crate::policy_types::{PolicySnapshot, RuleCounts};
use crate::windivert_loader::{load_from_install_root, LoadedWinDivert, LoaderError};

/// Name of the packet thread, visible in a crash dump and a debugger.
pub const PACKET_THREAD_NAME: &str = "adpi-datapath";

/// How long config apply waits for the packet thread to install a swap.
///
/// The packet thread can only observe a new policy after recv returns. Waiting
/// forever would hang config apply on an idle service, so the snapshot stays
/// published and pending instead and status keeps reporting the last installed
/// snapshot until the next captured packet.
const POLICY_ACK_TIMEOUT: Duration = Duration::from_millis(250);

/// Bounded cadence of the packet-loop maintenance pass.
///
/// The pass scans pending handshakes and abandoned ClientHello reassemblies at
/// most once per second. It keeps its own cadence instant, independent of the
/// pipeline's per-packet reap gate: packets arriving at or above the cadence
/// refresh that gate on every packet and must not starve this pass. A fully
/// idle loop still cannot tick while it is blocked in a driver recv: the pass
/// runs on the next loop iteration after the first packet returns, or at
/// shutdown, which accounts every remaining abandoned reassembly exactly once.
/// Nothing is reaped retroactively on the returning packet.
pub const HANDSHAKE_PRUNE_INTERVAL: Duration = Duration::from_secs(1);

/// Event Log channel for audit records.
///
/// The service source is usually registered by the installer, but a local
/// build or an uninstalled run may not have it. Audit writes are best effort:
/// the rolling file is the source of truth for `log-tail`, so an unavailable
/// Event Log degrades to a no-op instead of disabling the file log.
enum ProductionEventLog {
    /// The registered `AdaptiveDPI` source accepted the handle.
    Windows(WindowsEventLog),
    /// Registration failed or the source is absent; records are dropped here.
    Discard,
}

impl EventLogSink for ProductionEventLog {
    fn write(
        &mut self,
        level: EventLevel,
        event_id: u32,
        message: &str,
    ) -> Result<(), EventLogError> {
        match self {
            Self::Windows(events) => events.write(level, event_id, message),
            Self::Discard => Ok(()),
        }
    }
}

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
    /// Directory for the rolling audit log.
    ///
    /// The packet thread writes flow decisions here and `log-tail` reads the
    /// same file, so the producer and the reader must never disagree about the
    /// path. A test or a caller that supplies its own directory gets an
    /// isolated log instead of touching ProgramData.
    pub log_dir: PathBuf,
    /// Persisted rank and configuration fingerprint applied at startup.
    ///
    /// None is a clean start: the file is absent, corrupt or stale. Applying
    /// fills only empty scores of existing candidates and changes no packet
    /// decision by itself.
    pub learned: Option<LearnedSeed>,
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
    /// The data path is fatally degraded and must be terminated.
    ///
    /// Either the driver did not leave recv within the fail-open budget (the
    /// module may still be in use, so the loader is kept alive on purpose), or
    /// the packet loop panicked. Either way the service must stop or terminate
    /// the process (docs/spec.md 6.3).
    CloseFailed,
    /// The data path is already stopped; pause and resume are refused.
    Stopped,
    /// The requested policy version is not newer than the desired one.
    ///
    /// A stale config request must never replace a newer desired snapshot.
    StaleVersion,
    /// A newer snapshot was installed before this generation could be.
    ///
    /// The caller's version was not the one that became active; it must not be
    /// reported as applied.
    Superseded,
    /// The data path is in maintenance direct mode; test overrides are rejected.
    Paused,
    /// The test override request was rejected due to invalid domain, strategy,
    /// or TTL.
    InvalidTestOverride(String),
}

impl fmt::Display for DataPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Loader(error) => write!(f, "WinDivert loader failed: {error}"),
            Self::Adapter(error) => write!(f, "WinDivert adapter failed: {error}"),
            Self::Policy(message) => write!(f, "runtime policy is invalid: {message}"),
            Self::Thread(error) => write!(f, "packet thread could not start: {error}"),
            Self::CloseFailed => {
                f.write_str("the data path is fatally degraded; the process must terminate")
            }
            Self::Stopped => f.write_str("the data path is stopped"),
            Self::StaleVersion => {
                f.write_str("the policy snapshot is stale; a newer version is already desired")
            }
            Self::Superseded => {
                f.write_str("the policy snapshot was superseded by a newer installation")
            }
            Self::Paused => f.write_str("the data path is paused in maintenance direct mode"),
            Self::InvalidTestOverride(message) => {
                write!(f, "invalid test override: {message}")
            }
        }
    }
}

impl std::error::Error for DataPathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Loader(error) => Some(error),
            Self::Adapter(error) => Some(error),
            Self::Thread(error) => Some(error),
            Self::Policy(_)
            | Self::CloseFailed
            | Self::Stopped
            | Self::StaleVersion
            | Self::Superseded
            | Self::Paused
            | Self::InvalidTestOverride(_) => None,
        }
    }
}

/// Immutable runtime policy built from a configuration bundle.
///
/// It is the exact snapshot the data path starts with: the pipeline settings,
/// the selector policy and the per-domain strategy candidates. The control
/// plane replaces this snapshot at runtime through
/// [DataPathControl::replace_policy].
///
/// # auto_switch is not part of the snapshot
///
/// service.limits.auto_switch is intentionally not carried here. The selector
/// starts with outcome recording disabled and the control plane enables it only
/// through [DataPathControl::set_auto_switch], an explicit admin command. A
/// config apply therefore cannot silently turn adaptive switching on.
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
    /// Compiled wildcard-suffix and IPv4 CIDR rules, including exclusions.
    ///
    /// The exact map above stays the hot path for exact names. This index adds
    /// the patterns the exact map cannot express without enumerating DNS, and
    /// carries every exclude pattern so exclusions win at match time.
    pub rule_index: RuleIndex,
    /// Human-readable notes about rules that cannot be represented safely.
    ///
    /// Such rules never widen capture or transformation; they only keep the
    /// affected domain direct. A wildcard allow or a CIDR allow is now
    /// representable, so a non-empty list is a real operator warning.
    pub skipped_rules: Vec<String>,
    /// UDP/QUIC handling, disabled unless the bundle enables it.
    ///
    /// None keeps every UDP datagram direct. The allowlist is the same compiled
    /// rule set as the TCP selector, so enabling QUIC never invents a second
    /// allowlist. The pipeline consumes the copy in [PipelineConfig::quic], so
    /// this field mirrors it for diagnostics only and is not published in the
    /// status snapshot; both are built from the same value.
    pub quic: Option<QuicPipelineConfig>,
}

impl RuntimePolicy {
    /// Returns the selector rule set built from this snapshot.
    ///
    /// The controller receives one value instead of the two fields, so an
    /// exact-only compatibility call and a full production call have the same
    /// shape.
    #[must_use]
    pub fn rule_candidates(&self) -> RuleCandidates {
        RuleCandidates::new(self.candidates.clone(), self.rule_index.clone())
    }

    /// Returns applied rule counts by pattern kind.
    #[must_use]
    pub fn rule_counts(&self) -> RuleCounts {
        RuleCounts {
            exact: self.candidates.len(),
            suffix: self.rule_index.suffix_count(),
            ipv4: self.rule_index.ipv4_count(),
        }
    }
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
///
/// # Inert after close
///
/// Once close returns Closed or AlreadyClosed (or reports a sticky failure), no
/// method on this handle may enter the loaded module again: no parameter
/// get/set, no shutdown, no recv/send, no helper calls. Control clones may
/// outlive [LoadedWinDivert], so an adapter that kept calling function pointers
/// after close would jump into an unloaded image. The WinDivert adapter
/// satisfies this because its closed channel clears the handle and every later
/// operation returns Closed without touching the table.
pub trait AdapterHandle: fmt::Debug + Send + Sync {
    /// Closes the handle and reinjects everything that is still pending.
    fn close(&self) -> CloseOutcome;

    /// Returns true while the handle still accepts and returns packets.
    fn is_open(&self) -> bool;

    /// Returns true when a close ever failed, even if a later close reports
    /// AlreadyClosed.
    ///
    /// The adapter's own close failure is transient by design (recv may return
    /// and finish the close), but the failure itself is permanent evidence. The
    /// composition root treats it as fatal so AlreadyClosed cannot hide it.
    fn close_failed_sticky(&self) -> bool {
        false
    }

    /// Returns the final adapter counters, when the adapter exposes them.
    ///
    /// The composition root publishes them once, after the successful close,
    /// so the process metrics show real losses instead of disappearing with
    /// the handle.
    fn stats(&self) -> Option<AdapterStats> {
        None
    }
}

/// Recoverability contract for errors returned by the packet source.
///
/// The composition root keeps reading after a recoverable error and lets the
/// adapter watchdog and close logic handle a sustained series. A terminal error
/// ends capture: the loop closes the handle so the ordinary direct path resumes.
pub trait RecoverableSourceError {
    /// Returns true when the packet loop may keep reading after this error.
    fn is_recoverable(&self) -> bool;
}

impl RecoverableSourceError for DivertError {
    /// Recoverable: Overloaded (the bounded direct drain yielded to the driver)
    /// and Recv (one failed recv; the adapter watchdog closes the handle itself
    /// after a sustained series).
    ///
    /// Terminal: Closed (no reader can succeed), Open, Version, Param,
    /// FilterNul (the handle was never usable) and Send (a send failure is not
    /// a valid recv result and means the handle state is unknown).
    fn is_recoverable(&self) -> bool {
        match self {
            Self::Overloaded | Self::Recv { .. } => true,
            Self::FilterNul
            | Self::Open { .. }
            | Self::Version { .. }
            | Self::Param { .. }
            | Self::Send { .. }
            | Self::CloseFailed
            | Self::Closed => false,
        }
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
    /// # Safety
    ///
    /// The loader must outlive the returned adapter, its source and sink, and
    /// every use of the WinDivert function table. [OpenedAdapter] carries no
    /// lifetime, and the table is a Copy set of raw code pointers, so nothing
    /// in the type system pins the adapter to the module. Callers must keep the
    /// loader alive (for example in the owning [DataPath]) and close the
    /// adapter before releasing it.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::Adapter] when opening or configuration fails
    /// cleanly. If rollback cannot release a native handle, return
    /// [DataPathError::CloseFailed] so the caller keeps the loader resident.
    ///
    /// Calling it without an unsafe block must not compile:
    ///
    /// ~~~compile_fail
    /// # use adpi_win::metrics::LocalMetrics;
    /// # use adpi_win::production::{DataPathConfig, DataPathError, DataPathFactory};
    /// # fn call<F: DataPathFactory>(
    /// #     factory: &F,
    /// #     loader: &F::Loader,
    /// #     config: &DataPathConfig,
    /// #     metrics: &LocalMetrics,
    /// # ) -> Result<(), DataPathError> {
    /// factory.open(loader, config, metrics)?;
    /// # Ok(())
    /// # }
    /// ~~~
    unsafe fn open(
        &self,
        loader: &Self::Loader,
        config: &DataPathConfig,
        metrics: &LocalMetrics,
    ) -> Result<OpenedAdapter<Self::Source, Self::Sink>, DataPathError>;

    /// Returns a hook that runs inside the packet thread before the controller
    /// and pipeline are built.
    ///
    /// Production does nothing. Tests override it to panic inside the guarded
    /// job body; a panic in the spawn wrapper happens before the job exists and
    /// is covered by stop's join-error path.
    fn packet_thread_hook(&self) -> Box<dyn FnOnce() + Send + 'static> {
        Box::new(|| ())
    }

    /// Whether the packet thread opens the real Windows Event Log for audit.
    ///
    /// Production returns true. Tests return false so a source registered on
    /// the machine is never written by the suite.
    fn audit_event_log(&self) -> bool {
        true
    }

    /// Test-only seam: makes the next strategy transform panic.
    ///
    /// Production returns false and never reads it. Tests override it to drive
    /// the real transform-panic fail-open path through the composition. The
    /// pipeline side of this seam exists only in debug builds.
    fn transform_panic_for_test(&self) -> bool {
        false
    }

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
    observation_interrupt: Arc<ObservationInterrupt>,
    handle: Arc<dyn AdapterHandle>,
    metrics: LocalMetrics,
    paused: AtomicBool,
    stopping: AtomicBool,
    /// Sticky fatal state: a failed close or a packet-loop panic.
    fatal: AtomicBool,
    /// A normal close is in progress; `is_open` may already be false.
    closing: AtomicBool,
    /// The adapter closed the handle outside DataPathState (AlreadyClosed first).
    self_closed: AtomicBool,
    closed_by_worker: AtomicBool,
    paused_at_exit: AtomicBool,
    /// Serializes running/paused/stopping transitions.
    transition: Mutex<()>,
    /// Serializes the actual close call without blocking outcome readers.
    close_gate: Mutex<()>,
    /// First close outcome. Sticky and never replaced by a later close.
    outcome: Mutex<Option<CloseOutcome>>,
}

impl DataPathState {
    fn new(handle: Arc<dyn AdapterHandle>, metrics: LocalMetrics) -> Self {
        Self {
            observation_interrupt: Arc::new(ObservationInterrupt::default()),
            handle,
            metrics,
            paused: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            fatal: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            self_closed: AtomicBool::new(false),
            closed_by_worker: AtomicBool::new(false),
            paused_at_exit: AtomicBool::new(false),
            transition: Mutex::new(()),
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

    fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    fn is_self_closed(&self) -> bool {
        self.self_closed.load(Ordering::SeqCst)
    }

    /// Serializes pause, resume and mark_stopping.
    ///
    /// The check-then-set in pause must not race a stop: without the gate a
    /// pause could observe "not stopping" and then set paused after stop had
    /// already cleared it, resurrecting a false maintenance mode. With the gate
    /// a pause either completes before stop (and stop then clears it) or sees
    /// stopping and is refused.
    fn transition_gate(&self) -> MutexGuard<'_, ()> {
        self.transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn pause(&self) -> Result<(), DataPathError> {
        let _gate = self.transition_gate();
        if self.is_failed() {
            return Err(DataPathError::CloseFailed);
        }
        if self.stopping.load(Ordering::SeqCst) {
            return Err(DataPathError::Stopped);
        }
        self.paused.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn resume(&self) -> Result<(), DataPathError> {
        let _gate = self.transition_gate();
        if self.is_failed() {
            return Err(DataPathError::CloseFailed);
        }
        if self.stopping.load(Ordering::SeqCst) {
            return Err(DataPathError::Stopped);
        }
        self.paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Atomically enters the stopping state and clears maintenance mode.
    fn mark_stopping(&self) {
        let _gate = self.transition_gate();
        if self.stopping.load(Ordering::SeqCst) {
            return;
        }
        self.paused_at_exit
            .store(self.is_paused(), Ordering::SeqCst);
        self.stopping.store(true, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
    }

    fn mark_fatal(&self) {
        self.fatal.store(true, Ordering::SeqCst);
    }

    /// Closes the adapter exactly once and keeps the first outcome.
    ///
    /// The outcome is sticky: a later close never replaces a Failed result with
    /// AlreadyClosed, because stop has to decide whether the module may be
    /// released from the first, real answer. Any thread may be the first
    /// closer, including the packet loop on a source error.
    fn close(&self) -> CloseOutcome {
        self.close_inner(false)
    }

    fn close_from_worker(&self) -> CloseOutcome {
        self.close_inner(true)
    }

    fn close_inner(&self, from_worker: bool) -> CloseOutcome {
        let _gate = self
            .close_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(sticky) = self.close_outcome() {
            return sticky;
        }
        // A panicking adapter must not unwind stop or the packet-thread
        // cleanup. The handle state is unknown, so the outcome is Failed.
        self.closing.store(true, Ordering::SeqCst);
        let closed =
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.handle.close())) {
                Ok(outcome) => outcome,
                Err(_) => CloseOutcome::Failed,
            };
        // First AlreadyClosed under close_gate means the adapter closed the
        // handle outside DataPathState (watchdog), so no outcome was recorded
        // by a normal close. That is a sticky self-close, not a normal stop.
        let self_closed = closed == CloseOutcome::AlreadyClosed;
        if self_closed {
            self.self_closed.store(true, Ordering::SeqCst);
        }
        // Keep self-close distinct from a panic: both fail this control, but
        // a watchdog release can permit a new component after joining.
        // The adapter may have failed a close earlier (for example from the
        // sink watchdog) and only report AlreadyClosed now. The sticky flag
        // wins: AlreadyClosed must never hide a real failure.
        let failed = closed.is_failed() || self.handle.close_failed_sticky();
        if failed {
            self.mark_fatal();
        }
        self.closed_by_worker.store(from_worker, Ordering::SeqCst);
        let recorded = if failed { CloseOutcome::Failed } else { closed };
        *self
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(recorded);
        // Keep closing set until the outcome is visible to status readers.
        self.closing.store(false, Ordering::SeqCst);
        if let Some(stats) = self.handle.stats() {
            for (name, value) in stats.adapter_metrics() {
                if value != 0 {
                    self.metrics.increment(name, value);
                }
            }
        }
        recorded
    }

    fn close_outcome(&self) -> Option<CloseOutcome> {
        *self
            .outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns true for every fatal cause: failed close, loop panic or
    /// an adapter self-close recorded as AlreadyClosed without a prior outcome.
    fn is_failed(&self) -> bool {
        self.fatal.load(Ordering::SeqCst)
            || self.self_closed.load(Ordering::SeqCst)
            || self.close_outcome().is_some_and(CloseOutcome::is_failed)
    }
}

/// Policy and its version under one lock so the control plane can swap them
/// atomically.
#[derive(Debug)]
struct LivePolicy {
    // The desired policy may have been published just before recv woke for
    // shutdown. Only the packet thread can attest to the installed snapshot.
    installed: RuntimePolicy,
    /// Latest desired snapshot published by the control plane.
    version: Option<u64>,
    policy: RuntimePolicy,
    /// Monotonic generation of the desired snapshot.
    generation: u64,
    /// Generation the packet thread has actually installed in the pipeline.
    applied_generation: u64,
    /// Version of the snapshot the packet thread is running.
    active_version: Option<u64>,
    /// Skipped rules of the snapshot the packet thread is running.
    active_skipped_rules: Vec<String>,
    /// Applied exact/suffix/IPv4 rule counts of that same snapshot.
    active_rule_counts: RuleCounts,
    /// True after the startup version was recorded once.
    initial_version_recorded: bool,
    /// True once the packet thread can no longer install a snapshot.
    thread_ended: bool,
}

/// One published snapshot ready for the packet thread.
///
/// The fields are generation, version, skipped rules, applied rule counts and
/// the policy itself; they always travel together under one lock.
type PendingPolicy = (u64, Option<u64>, Vec<String>, RuleCounts, RuntimePolicy);

/// Shared live policy plus the wakeup used by replace_policy waiters.
#[derive(Debug)]
struct LivePolicyState {
    inner: Mutex<LivePolicy>,
    changed: Condvar,
    /// Shared selector snapshot and the explicit auto_switch gate.
    ///
    /// It lives beside the policy because the controller is constructed in the
    /// packet thread, while status and the admin command come from the control
    /// plane. The runtime is the only shared mutable selection state.
    selection: Arc<SelectionRuntime>,
    /// Number of callers committed to wait for a published snapshot.
    ///
    /// Publication happens before this counter is incremented, so a non-zero
    /// value proves both the publish and the waiter entry without timing
    /// assumptions in stop/fatal tests.
    waiters: AtomicUsize,
}

impl LivePolicyState {
    fn new(policy: RuntimePolicy) -> Self {
        let skipped_rules = policy.skipped_rules.clone();
        let rule_counts = policy.rule_counts();
        Self {
            inner: Mutex::new(LivePolicy {
                installed: policy.clone(),
                version: None,
                policy,
                generation: 1,
                applied_generation: 1,
                active_version: None,
                active_skipped_rules: skipped_rules,
                active_rule_counts: rule_counts,
                initial_version_recorded: false,
                thread_ended: false,
            }),
            changed: Condvar::new(),
            waiters: AtomicUsize::new(0),
            selection: Arc::new(SelectionRuntime::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, LivePolicy> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn for_restart(&self) -> Self {
        let live = self.lock();
        let mut next = Self::new(live.installed.clone());
        next.selection = Arc::clone(&self.selection);
        {
            let mut initial = next.lock();
            initial.version = live.active_version;
            initial.active_version = live.active_version;
            initial.initial_version_recorded = true;
        }
        next
    }

    /// Returns the desired policy generation and a cloned snapshot.
    fn pending(&self) -> Option<PendingPolicy> {
        let live = self.lock();
        if live.generation <= live.applied_generation {
            return None;
        }
        Some((
            live.generation,
            live.version,
            live.policy.skipped_rules.clone(),
            live.policy.rule_counts(),
            live.policy.clone(),
        ))
    }

    /// Records the snapshot the packet thread built or installed.
    fn mark_applied(
        &self,
        generation: u64,
        version: Option<u64>,
        skipped_rules: Vec<String>,
        rule_counts: RuleCounts,
    ) {
        {
            let mut live = self.lock();
            if generation > live.applied_generation {
                live.applied_generation = generation;
                live.active_version = version;
                live.active_skipped_rules = skipped_rules;
                live.active_rule_counts = rule_counts;
            }
        }
        self.changed.notify_all();
    }

    /// Ends policy waits once the packet thread can no longer apply a swap.
    fn mark_thread_ended(&self) {
        self.lock().thread_ended = true;
        self.changed.notify_all();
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
    policy: Arc<LivePolicyState>,
    /// TTL-bounded DNS observations shared with the packet thread.
    resolver: SharedDnsCache,
}

impl DataPathControl {
    pub(crate) fn observation_interrupt(&self) -> Arc<ObservationInterrupt> {
        Arc::clone(&self.state.observation_interrupt)
    }

    /// Puts the packet pipeline into maintenance direct mode.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::CloseFailed] when an earlier close failed: that
    /// state is fatal and the caller must terminate the process.
    /// Returns [DataPathError::Stopped] when the data path already stopped
    /// normally.
    pub fn pause(&self) -> Result<(), DataPathError> {
        self.state.pause()?;
        self.clear_test_override();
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
        self.state.resume()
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

    /// Returns true while a normal close is in progress.
    ///
    /// `is_open` may already be false before the close outcome is recorded.
    /// Service status uses this flag to avoid treating that window as fatal.
    #[must_use]
    pub fn is_closing(&self) -> bool {
        self.state.is_closing()
    }

    /// Returns true when the adapter closed the handle outside DataPathState.
    ///
    /// The first close that reports AlreadyClosed without a prior outcome is
    /// a sticky self-close: the service must stop/terminate, not report a
    /// normal Stopped.
    #[must_use]
    pub fn is_self_closed(&self) -> bool {
        self.state.is_self_closed()
    }

    /// Returns true when the data path is fatally degraded.
    ///
    /// Set by a failed close or by a panic in the packet loop. This is the
    /// sticky fatal signal for Task 4: once true it never goes back to false,
    /// even when stop is called again or a later close call is short-circuited
    /// by the stored outcome.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.state.is_failed()
    }

    /// Returns a copy of the latest desired runtime policy.
    ///
    /// Diagnostics can read the skipped rules and the effective candidates.
    /// The packet thread may still be running the previous snapshot until it
    /// installs this one; [DataPathControl::policy_snapshot] is the honest
    /// accessor for the snapshot that is actually active.
    #[must_use]
    pub fn policy(&self) -> RuntimePolicy {
        self.policy.lock().policy.clone()
    }

    /// Reads the active policy version and skipped rules together.
    ///
    /// The value is the snapshot the packet thread has installed in the
    /// pipeline, not merely the latest request. Replacing the policy updates
    /// the desired generation under the same lock; a reader can never observe
    /// a version from one snapshot and skipped rules from another.
    #[must_use]
    pub fn policy_snapshot(&self) -> PolicySnapshot {
        let live = self.policy.lock();
        PolicySnapshot {
            version: live.active_version,
            skipped_rules: live.active_skipped_rules.clone(),
            rule_counts: live.active_rule_counts,
        }
    }

    /// Returns the latest policy version published to the control port.
    ///
    /// Unlike [DataPathControl::policy_snapshot], whose `version` reflects the
    /// snapshot already installed by the packet thread (`active_version`), this
    /// returns the desired `version` recorded by [DataPathControl::replace_policy]
    /// or initial attach bookkeeping. While an idle pipeline is still waiting to
    /// acknowledge a swap, `published_policy_version()` is already updated even
    /// though `policy_snapshot().version` remains on the previous version.
    #[must_use]
    pub fn published_policy_version(&self) -> Option<u64> {
        self.policy.lock().version
    }

    /// Publishes one TTL-bounded DNS observation for IP-only classification.
    ///
    /// The observation is passive evidence: it never overrides a Host or SNI
    /// that the packet itself carries, an IP-literal authority keeps the
    /// security-review direct rule, and a flow without a fresh observation
    /// stays direct. The entry expires after `ttl`, capped by
    /// [`crate::dns_cache::MAX_OBSERVATION_TTL_MS`]. Returns false when `ttl`
    /// is zero and nothing was stored.
    ///
    /// No network call is made here: the caller supplies what DNS already
    /// answered. This is the seam for a DNS observation source; the default
    /// composition publishes nothing, so behavior is unchanged until one is
    /// wired.
    pub fn observe_dns(&self, ip: IpAddr, domain: DomainName, ttl: Duration) -> bool {
        let now_ms = SystemClock::new().wall_clock_ms();
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        self.resolver.observe(ip, domain, ttl_ms, now_ms)
    }

    /// Returns the number of stored DNS observations, stale ones included.
    ///
    /// Diagnostic only: stale entries are ignored by the resolver even before
    /// they are purged.
    #[must_use]
    pub fn dns_observation_count(&self) -> usize {
        self.resolver.len()
    }

    /// Returns the last published adaptive-selection snapshot.
    ///
    /// Values come from the packet thread's controller through the shared
    /// runtime: active strategy, last switch reason and the auto_switch gate.
    /// Before any decision the domain list is empty, which is the honest state
    /// rather than a fabricated strategy.
    #[must_use]
    pub fn selection_status(&self) -> SelectionStatus {
        self.policy.selection.status()
    }

    /// Returns the shared selection runtime.
    ///
    /// The learned-state writer runs outside the packet thread and can only
    /// read the published rank snapshot through this handle; the selector
    /// itself stays on the packet thread.
    #[must_use]
    pub fn selection_runtime(&self) -> Arc<SelectionRuntime> {
        Arc::clone(&self.policy.selection)
    }

    /// Enables or disables automatic outcome recording for the selector.
    ///
    /// This is an explicit administrative control, not part of
    /// [RuntimePolicy]: config apply cannot turn adaptive switching on.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::CloseFailed] when the data path is fatally
    /// degraded and [DataPathError::Stopped] after [DataPath::stop].
    pub fn set_auto_switch(&self, enabled: bool) -> Result<(), DataPathError> {
        if self.state.is_failed() {
            return Err(DataPathError::CloseFailed);
        }
        if self.state.is_stopping() {
            return Err(DataPathError::Stopped);
        }
        self.policy.selection.set_auto_switch(enabled);
        Ok(())
    }

    /// Sets a temporary calibration strategy override for one domain.
    ///
    /// Validates that the data path is open and not paused, `ttl` is within
    /// `1..=15` seconds, `domain` is a valid host name, and `strategy` is
    /// either `"direct"` or an enabled strategy in the active runtime policy.
    ///
    /// # Errors
    ///
    /// Returns [`DataPathError::CloseFailed`] on a fatally degraded data path,
    /// [`DataPathError::Stopped`] when closed/stopped, [`DataPathError::Paused`]
    /// during maintenance mode, or [`DataPathError::InvalidTestOverride`] for
    /// invalid domain, TTL, or disabled/unknown strategy.
    pub fn set_test_override(
        &self,
        domain: &str,
        strategy: &str,
        ttl: Duration,
    ) -> Result<(), DataPathError> {
        if self.state.is_failed() {
            return Err(DataPathError::CloseFailed);
        }
        if self.state.is_stopping() || !self.is_open() {
            return Err(DataPathError::Stopped);
        }
        if self.state.is_paused() {
            return Err(DataPathError::Paused);
        }
        let parsed_domain = DomainName::parse(domain)
            .map_err(|error| DataPathError::InvalidTestOverride(error.to_string()))?;
        if ttl < MIN_TEST_OVERRIDE_TTL || ttl > MAX_TEST_OVERRIDE_TTL {
            return Err(DataPathError::InvalidTestOverride(format!(
                "test override TTL must be {}..={} seconds",
                MIN_TEST_OVERRIDE_TTL.as_secs(),
                MAX_TEST_OVERRIDE_TTL.as_secs()
            )));
        }
        let resolved_strategy = if strategy == "direct" {
            let live = self.policy.lock();
            if live.thread_ended {
                return Err(DataPathError::Stopped);
            }
            None
        } else {
            let id = StrategyId::new(strategy);
            let live = self.policy.lock();
            if live.thread_ended {
                return Err(DataPathError::Stopped);
            }
            if live.policy.pipeline.strategies.get(&id).is_none() {
                return Err(DataPathError::InvalidTestOverride(format!(
                    "strategy '{strategy}' is not enabled in the active runtime policy"
                )));
            }
            Some(id)
        };
        self.policy
            .selection
            .set_test_override(parsed_domain, resolved_strategy, ttl);
        if self.state.is_paused() {
            self.clear_test_override();
            return Err(DataPathError::Paused);
        }
        Ok(())
    }

    /// Clears any active calibration test override.
    pub fn clear_test_override(&self) {
        self.policy.selection.clear_test_override();
    }

    /// Returns the enabled strategy IDs from the desired runtime policy.
    #[must_use]
    pub fn enabled_strategies(&self) -> Vec<String> {
        self.policy
            .lock()
            .policy
            .pipeline
            .strategies
            .iter()
            .map(|strategy| strategy.id.as_str().to_owned())
            .collect()
    }

    /// Replaces policy, version and skipped rules as one atomic snapshot.
    ///
    /// The desired snapshot is published under the single live-policy lock, so
    /// version and skipped rules always change together. The packet thread
    /// installs that snapshot in its pipeline after the next recv and only then
    /// records it through [DataPathControl::policy_snapshot]. This method waits
    /// for that acknowledgement, but a pipeline blocked in recv cannot
    /// acknowledge without traffic: after a bounded wait the snapshot stays
    /// published and pending, and status continues to report the last installed
    /// snapshot instead of claiming an unapplied version.
    ///
    /// Existing flow pins are not cleared. Pinned flows finish their current
    /// strategy until handshake completion or pin TTL; new flows use the new
    /// candidates. The caller must not hold the service data_path lock while
    /// calling this method (see the Task 4 lock order).
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::CloseFailed] when the data path is fatally
    /// degraded and [DataPathError::Stopped] when the packet thread has already
    /// ended. In both cases the old policy/version remains active.
    pub fn replace_policy(
        &self,
        policy: RuntimePolicy,
        version: Option<u64>,
    ) -> Result<(), DataPathError> {
        if self.state.is_failed() {
            return Err(DataPathError::CloseFailed);
        }
        if self.state.is_stopping() {
            // A stop may still be in progress. Poll until the close latches
            // fatal or the packet thread ends, so a failed close is not hidden
            // behind the stopping flag.
            self.policy.waiters.fetch_add(1, Ordering::SeqCst);
            let result = self.wait_for_stop_outcome();
            self.policy.waiters.fetch_sub(1, Ordering::SeqCst);
            return result;
        }
        let target = {
            let mut live = self.policy.lock();
            if live.thread_ended {
                return Err(DataPathError::Stopped);
            }
            if let Some(current) = live.version {
                match version {
                    Some(requested) if requested > current => {}
                    _ => return Err(DataPathError::StaleVersion),
                }
            }
            live.policy = policy;
            live.version = version;
            live.generation = live.generation.wrapping_add(1);
            live.generation
        };
        self.clear_test_override();
        self.policy.changed.notify_all();
        // Publication is complete before the waiter is counted. Tests use the
        // counter to stop/fail the data path only after this point.
        self.policy.waiters.fetch_add(1, Ordering::SeqCst);
        let result = self.wait_for_policy(target, version);
        self.policy.waiters.fetch_sub(1, Ordering::SeqCst);
        result
    }

    /// Returns the number of callers committed to a policy wait.
    ///
    /// Diagnostic/test seam only. A non-zero value means either a published
    /// snapshot is waiting for installation or a stop outcome is being polled;
    /// in both cases the caller has passed the initial state check.
    #[doc(hidden)]
    #[must_use]
    pub fn policy_waiter_count(&self) -> usize {
        self.policy.waiters.load(Ordering::SeqCst)
    }

    /// Waits for an in-progress stop to resolve into a terminal state.
    ///
    /// The close may not have latched its outcome yet when the stopping flag is
    /// observed. Poll the same bounded budget and prefer the fatal close over
    /// the normal stop. Timeout is Stopped: a stopping pipeline cannot install
    /// a new snapshot.
    fn wait_for_stop_outcome(&self) -> Result<(), DataPathError> {
        let deadline = Instant::now() + POLICY_ACK_TIMEOUT;
        let mut live = self.policy.lock();
        loop {
            if self.state.is_failed() {
                return Err(DataPathError::CloseFailed);
            }
            if live.thread_ended {
                return Err(DataPathError::Stopped);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(DataPathError::Stopped);
            }
            let wait = (deadline - now).min(Duration::from_millis(25));
            let (guard, _) = self
                .policy
                .changed
                .wait_timeout(live, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            live = guard;
        }
    }

    /// Waits for the packet thread to install a published generation.
    ///
    /// A bounded wait keeps config apply responsive when the packet thread is
    /// blocked in recv and no traffic arrives. The snapshot is already
    /// published at that point; the next captured packet installs it before
    /// classification, and status flips to it at that moment.
    fn wait_for_policy(&self, target: u64, version: Option<u64>) -> Result<(), DataPathError> {
        let deadline = Instant::now() + POLICY_ACK_TIMEOUT;
        let mut live = self.policy.lock();
        loop {
            if live.applied_generation >= target {
                // Only the exact generation may acknowledge this waiter.
                // A later generation (including a versionless one, where both
                // active versions are None) means this snapshot was superseded.
                return if live.applied_generation == target && live.active_version == version {
                    Ok(())
                } else {
                    Err(DataPathError::Superseded)
                };
            }
            if self.state.is_failed() {
                return Err(DataPathError::CloseFailed);
            }
            if live.thread_ended {
                return Err(DataPathError::Stopped);
            }
            let now = Instant::now();
            if now >= deadline {
                // A normal idle recv leaves the snapshot published and
                // pending. If a stop is in progress, there is no live pipeline
                // left to install it, so report Stopped instead.
                return if self.state.is_stopping() {
                    Err(DataPathError::Stopped)
                } else {
                    Ok(())
                };
            }
            let wait = (deadline - now).min(Duration::from_millis(25));
            let (guard, _) = self
                .policy
                .changed
                .wait_timeout(live, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            live = guard;
        }
    }

    /// Records the version of the initial snapshot attached at startup.
    ///
    /// This is attach bookkeeping only: it is accepted only while the first
    /// snapshot is still active (generation 1) and only once for a concrete
    /// version. Repeated calls, a later None, or an older version are ignored,
    /// so bookkeeping cannot regress the desired or installed version. Config
    /// apply uses [DataPathControl::replace_policy].
    pub fn set_policy_snapshot_version(&self, version: Option<u64>) {
        let mut live = self.policy.lock();
        if live.generation == 1
            && live.applied_generation == 1
            && !live.initial_version_recorded
            && version.is_some()
        {
            live.version = version;
            live.active_version = version;
            live.initial_version_recorded = true;
        }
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
        self.clear_test_override();
        self.state.close()
    }
}

/// A running production data path.
///
/// The release order is an explicit contract of [DataPath::stop], not a
/// property of the field layout: stop closes the adapter, joins the packet
/// thread, and only then drops the loader. When the close is Failed it leaks
/// the loader and the thread handle on purpose instead of releasing them.
/// Field order alone provides no lifetime protection.
pub struct DataPath<L = LoadedWinDivert> {
    control: DataPathControl,
    handle: Option<L>,
    thread: Option<JoinHandle<()>>,
    service: ServiceConfig,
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
    /// An idle blocking receive is healthy. Only a terminated worker qualifies.
    #[must_use]
    pub fn worker_finished(&self) -> bool {
        self.thread.as_ref().is_some_and(JoinHandle::is_finished)
    }

    fn can_restart(&self) -> bool {
        let state = &self.control.state;
        self.worker_finished()
            && state.closed_by_worker.load(Ordering::SeqCst)
            && !state.fatal.load(Ordering::SeqCst)
            && matches!(
                state.close_outcome(),
                Some(CloseOutcome::Closed | CloseOutcome::AlreadyClosed)
            )
            && !state.handle.close_failed_sticky()
            && !state.handle.is_open()
    }

    /// Reopen once after the old packet worker released its adapter.
    ///
    /// # Errors
    /// A panic, uncertain release or failed startup requires service recovery.
    pub fn restart_after_failure_with_factory<F>(
        &mut self,
        factory: &F,
        mut config: DataPathConfig,
        metrics: LocalMetrics,
        stop: &dyn Fn() -> bool,
    ) -> Result<bool, DataPathError>
    where
        F: DataPathFactory<Loader = L>,
        <F::Source as PacketSource>::Error: RecoverableSourceError,
    {
        if stop() || !self.worker_finished() {
            return Ok(false);
        }
        let eligible = self.can_restart();
        self.stop();
        if !eligible || self.control.state.fatal.load(Ordering::SeqCst) {
            return Err(DataPathError::CloseFailed);
        }
        if stop() {
            return Ok(false);
        }
        config.config.service = self.service.clone();
        let mut replacement =
            match start_component(factory, config, metrics, Some((&self.control, stop))) {
                Err(DataPathError::Stopped) => return Ok(false),
                result => result?,
            };
        if stop() {
            replacement.stop();
            if replacement.is_failed() {
                return Err(DataPathError::CloseFailed);
            }
            return Ok(false);
        }
        *self = replacement;
        Ok(true)
    }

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

    /// Returns true when the data path is fatally degraded.
    ///
    /// Set by a failed close or by a panic in the packet loop; the process must
    /// terminate in both cases.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.control.is_failed()
    }

    /// Returns the sticky first close outcome, or None while still open.
    #[must_use]
    pub fn close_outcome(&self) -> Option<CloseOutcome> {
        self.control.close_outcome()
    }

    /// Returns the latest desired runtime policy.
    ///
    /// This is the snapshot the control plane most recently published, which
    /// may still be pending until the packet thread installs it. Use
    /// [DataPathControl::policy_snapshot] for the installed version and
    /// skipped rules.
    #[must_use]
    pub fn policy(&self) -> RuntimePolicy {
        self.control.policy()
    }

    /// Puts the packet pipeline into maintenance direct mode.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::CloseFailed] when a close failed and the data
    /// path is fatally degraded; the process must terminate.
    /// Returns [DataPathError::Stopped] after [DataPath::stop].
    pub fn pause(&self) -> Result<(), DataPathError> {
        self.control.pause()
    }

    /// Leaves maintenance direct mode.
    ///
    /// # Errors
    ///
    /// Returns [DataPathError::CloseFailed] when a close failed and the data
    /// path is fatally degraded; the process must terminate.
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
        self.control.clear_test_override();
        self.control.state.mark_stopping();
        // Contract hardening: a panicking adapter must not unwind the caller.
        // The handle state is unknown, so the data path is fatal and the
        // loader/thread stay owned (leaked) instead of being released.
        let outcome =
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.control.close())) {
                Ok(outcome) => outcome,
                Err(_) => {
                    self.control.state.mark_fatal();
                    if let Some(loader) = self.handle.take() {
                        std::mem::forget(loader);
                    }
                    if let Some(thread) = self.thread.take() {
                        std::mem::forget(thread);
                    }
                    return;
                }
            };
        // Only a Failed close forbids releasing the module: recv may still be
        // inside it. A panic is fatal for reporting, but the thread unwound and
        // recv is no longer in flight, so a clean close may release the loader.
        if outcome.is_failed() {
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
            if thread.join().is_err() {
                // The pipeline panicked before or outside the guarded loop.
                // The join unwound it, so recv is not in flight and the loader
                // may be released, but the data path is still degraded and must
                // not look like a normal stop.
                self.control.state.mark_fatal();
            }
        }
        drop(self.handle.take());
    }
}

impl<L> Drop for DataPath<L> {
    fn drop(&mut self) {
        self.stop();
    }
}

impl DataPath {
    /// Attempts one recovery after a confirmed worker exit.
    ///
    /// # Errors
    /// Propagates an unsafe shutdown or a failed replacement startup.
    pub fn restart_after_failure(
        &mut self,
        config: DataPathConfig,
        metrics: LocalMetrics,
        stop: &dyn Fn() -> bool,
    ) -> Result<bool, DataPathError> {
        self.restart_after_failure_with_factory(&WindowsDataPathFactory, config, metrics, stop)
    }
}

/// Starts the production WinDivert data path from the official install root.
///
/// # Errors
///
/// Returns [DataPathError::Loader] when the install root or driver is rejected,
/// [DataPathError::Adapter] when the handle cannot be opened, and
/// [DataPathError::Policy] when the configuration cannot become a runtime
/// policy. Every rollback closes the adapter exactly once through the private
/// `DataPathState::close` and starts no thread; a normal close releases the
/// loader. If the rollback close is Failed (or the adapter reports a sticky
/// failure), the loader is leaked on purpose and
/// [DataPathError::CloseFailed] is returned; the process must terminate.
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
/// be spawned. A spawn failure rolls back through the same close path as
/// [start]: a fatal close replaces the original error with
/// [DataPathError::CloseFailed] and leaks the loader.
pub fn start_with_factory<F>(
    factory: &F,
    config: DataPathConfig,
    metrics: LocalMetrics,
) -> Result<DataPath<F::Loader>, DataPathError>
where
    F: DataPathFactory,
    <F::Source as PacketSource>::Error: RecoverableSourceError,
{
    start_component(factory, config, metrics, None)
}

fn start_component<F>(
    factory: &F,
    config: DataPathConfig,
    metrics: LocalMetrics,
    recovery: Option<(&DataPathControl, &dyn Fn() -> bool)>,
) -> Result<DataPath<F::Loader>, DataPathError>
where
    F: DataPathFactory,
    <F::Source as PacketSource>::Error: RecoverableSourceError,
{
    let loader = factory.load(&config.install_root)?;
    if recovery.is_some_and(|(_, stop)| stop()) {
        return Err(DataPathError::Stopped);
    }
    // SAFETY: the loader is moved into DataPath (or leaked on a fatal
    // rollback) and stays alive for the whole adapter lifetime; the adapter is
    // closed before DataPath releases the loader.
    let opened = match unsafe { factory.open(&loader, &config, &metrics) } {
        Ok(opened) => opened,
        Err(
            error @ (DataPathError::CloseFailed | DataPathError::Adapter(DivertError::CloseFailed)),
        ) => {
            return Err(release_after_rollback(loader, CloseOutcome::Failed, error));
        }
        Err(error) => return Err(error),
    };
    // The state exists before the policy so every startup rollback uses the
    // same sticky close path as stop.
    let mut state = DataPathState::new(Arc::clone(&opened.handle), metrics.clone());
    let live = match recovery {
        Some((_, stop)) if stop() => Err(DataPathError::Stopped),
        Some((previous, _)) => {
            state.paused.store(
                previous.state.paused_at_exit.load(Ordering::SeqCst),
                Ordering::SeqCst,
            );
            state.observation_interrupt = Arc::clone(&previous.state.observation_interrupt);
            Ok(previous.policy.for_restart())
        }
        None => build_runtime_policy(&config.config).map(LivePolicyState::new),
    };
    let state = Arc::new(state);
    let live = match live {
        Ok(live) => Arc::new(live),
        Err(error) => {
            let outcome = state.close();
            drop(opened);
            return Err(release_after_rollback(loader, outcome, error));
        }
    };
    // The writer is built inside the packet thread below: WindowsEventLog and
    // SelectorController are not Send, and neither outlives the thread anyway.
    let log_dir = config.log_dir.clone();
    let learned = config.learned.clone();
    // The cache is shared, but empty at startup: the packet thread only reads
    // it and the control plane only publishes explicit observations.
    let resolver = recovery.map_or_else(
        || SharedDnsCache::new(DEFAULT_TTL_MS),
        |(previous, _)| previous.resolver.clone(),
    );
    let control = DataPathControl {
        state: Arc::clone(&state),
        policy: Arc::clone(&live),
        resolver: resolver.clone(),
    };
    let OpenedAdapter {
        source,
        sink,
        handle: _,
    } = opened;
    let shutdown = Arc::clone(&state);
    let hook = factory.packet_thread_hook();
    let audit_event_log = factory.audit_event_log();
    #[cfg(debug_assertions)]
    let transform_panic_for_test = factory.transform_panic_for_test();
    let job_live = Arc::clone(&live);
    let resolver = control.resolver.clone();
    let job: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
        // The whole body is guarded: controller/pipeline construction happens
        // before run_packet_loop's own catch, and a panic there must not leave
        // the handle open without a reader.
        let body = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hook();
            // Read the current snapshot on this thread: a replace published
            // before the thread starts must be the one it builds from.
            let (generation, version, skipped_rules, rule_counts, policy) = {
                let live = job_live.lock();
                (
                    live.generation,
                    live.version,
                    live.policy.skipped_rules.clone(),
                    live.policy.rule_counts(),
                    live.policy.clone(),
                )
            };
            job_live.lock().installed = policy.clone();
            let rules = policy.rule_candidates();
            let clock = SystemClock::new();
            let mut controller = SelectorController::with_metrics_and_runtime_rules(
                policy.selection,
                rules,
                Arc::new(metrics.clone()),
                Arc::clone(&job_live.selection),
            );
            // Rank priors are applied before the first packet: the controller
            // reconciles the configured rules, then fills only empty scores.
            // A stale fingerprint or a clock from the future seeds nothing.
            if let Some(seed) = &learned {
                controller.apply_learned(seed, clock.now(), clock.wall_clock_ms());
            }
            // Flow decisions become audit records only when the selector is
            // wrapped: the bare SelectorController has an empty observe. The
            // writer lives on this thread, so a failing disk is counted by the
            // controller and never changes the packet outcome.
            //
            // The append is synchronous on purpose. Decisions are recorded per
            // classified handshake/flow decision, not per packet, so one open
            // and one append stay bounded; a queue would trade that for silent
            // drops and a join contract the data path does not need to carry.
            let log = RollingFileLog::new(log_dir, DEFAULT_MAX_LOG_BYTES);
            let audit_metrics = metrics.clone();
            let controller = AuditController::new_async_with(controller, log, move || {
                if audit_event_log {
                    match WindowsEventLog::open() {
                        Ok(events) => ProductionEventLog::Windows(events),
                        Err(_) => ProductionEventLog::Discard,
                    }
                } else {
                    ProductionEventLog::Discard
                }
            })
            .with_failure_hook(Box::new(move |_total| {
                audit_metrics.increment(crate::audit::AUDIT_FAILURE_METRIC, 1);
            }));
            // The pipeline resolves through SharedDnsCache: no DNS query is
            // made here and the cache starts empty. Only an explicit
            // `DataPathControl::observe_dns` source publishes TTL-bounded
            // entries, so an unclassified flow stays direct until then.
            let mut pipeline =
                Pipeline::new(policy.pipeline, source, sink, clock, metrics, resolver)
                    .with_controller(controller);
            #[cfg(debug_assertions)]
            if transform_panic_for_test {
                pipeline = pipeline.with_test_transform_panic();
            }
            job_live.mark_applied(generation, version, skipped_rules, rule_counts);
            run_packet_loop(&mut pipeline, &state, &job_live);
        }));
        if body.is_err() {
            // A panic escaped construction or the loop cleanup. Keep the same
            // contract as the loop: fatal, handle closed, no maintenance mode.
            state.mark_fatal();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.close()));
            state.mark_stopping();
            job_live.mark_thread_ended();
        }
    });
    let spawned = factory.spawn(job);
    match spawned {
        Ok(thread) => Ok(DataPath {
            control,
            handle: Some(loader),
            thread: Some(thread),
            service: config.config.service,
        }),
        Err(error) => {
            let outcome = shutdown.close();
            Err(release_after_rollback(
                loader,
                outcome,
                DataPathError::Thread(error),
            ))
        }
    }
}

/// Releases the loader after a startup rollback close.
///
/// Both rollback paths close through [DataPathState::close], so a sticky
/// Failed outcome (including an adapter that reports close_failed_sticky) is
/// honoured exactly like [DataPath::stop]. A fatal close leaks the loader on
/// purpose and supersedes the original error with
/// [DataPathError::CloseFailed]; the process must terminate rather than
/// FreeLibrary under a handle that may still be in use.
fn release_after_rollback<L>(
    loader: L,
    outcome: CloseOutcome,
    error: DataPathError,
) -> DataPathError {
    if outcome.is_failed() {
        std::mem::forget(loader);
        return DataPathError::CloseFailed;
    }
    drop(loader);
    error
}

fn handle_network_signal<
    Source: PacketSource,
    Sink: PacketSink,
    Policy: adpi_core::traits::Controller,
>(
    state: &DataPathState,
    pipeline: &mut Pipeline<Source, Sink, SystemClock, LocalMetrics, SharedDnsCache, Policy>,
) {
    match state.observation_interrupt.take() {
        Some(ObservationAction::NewNetwork) => pipeline.network_changed(),
        Some(ObservationAction::CancelPending) => pipeline.cancel_pending_observations(),
        None => {}
    }
}

/// Body of the packet thread.
fn run_packet_loop<Source, Sink, E>(
    pipeline: &mut Pipeline<
        Source,
        Sink,
        SystemClock,
        LocalMetrics,
        SharedDnsCache,
        AuditController<SelectorController, RollingFileLog, E>,
    >,
    state: &DataPathState,
    live: &LivePolicyState,
) where
    Source: PacketSource,
    Sink: PacketSink,
    Source::Error: RecoverableSourceError,
    E: EventLogSink,
{
    let mut panicked = false;
    loop {
        if state.is_stopping() {
            break;
        }
        // A panic must not leave the handle open without a reader. The loop
        // catches it here, marks the data path fatal and closes in cleanup.
        let step = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // Periodic maintenance on a bounded cadence: expired handshakes
            // and abandoned reassemblies are accounted independently of the
            // per-packet work, and a panic here is a fatal loop panic.
            handle_network_signal(state, pipeline);
            pipeline.prune_pending_handshakes_if_due(HANDSHAKE_PRUNE_INTERVAL);
            if state.is_paused() {
                pipeline.pause();
            } else {
                pipeline.resume();
            }
            // The swap is installed after recv and before classification, so
            // even a packet that wakes a blocked recv uses the new snapshot.
            pipeline.run_next_with(|pipeline| {
                // A sleep or network change may have happened during recv.
                // Discard the old context before classifying its first reply.
                handle_network_signal(state, pipeline);
                apply_pending_policy(pipeline, live)
            })
        }));
        match step {
            Ok(Ok(PipelineStep::Shutdown)) => break,
            Ok(Ok(_)) => {}
            Ok(Err(PipelineError::Source(error))) => {
                if !error.is_recoverable() {
                    break;
                }
                // Overloaded and a single Recv failure are normal: keep reading
                // and let the adapter watchdog close after a sustained series.
            }
            // The pipeline already tried the original once and does not retry a
            // partial delivery; the adapter closes the handle itself when send
            // failures become systematic. If that internal close already
            // failed, or succeeded (the sink reported Closed and is_open is
            // false), capture is terminal: stop reading and let cleanup record
            // the outcome. Only an open handle keeps the fail-open retry.
            Ok(Err(PipelineError::Sink { .. } | PipelineError::SinkPanic { .. })) => {
                if state.handle.close_failed_sticky() || !state.handle.is_open() {
                    // The failed output is back at the head of the FIFO and can
                    // never be delivered again. Drop it with the rest of the
                    // queue so the counter names the abandoned queue instead
                    // of spinning on the same packet.
                    pipeline.abandon_pending_delivery();
                    break;
                }
            }
            Err(_) => {
                panicked = true;
                break;
            }
        }
    }
    if panicked {
        state.mark_fatal();
    }
    // Cleanup runs under its own guard: a panic in shutdown must not skip the
    // close, and a panicking close still leaves a fatal signal behind.
    let shutdown = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pipeline.shutdown()));
    if shutdown.is_err() {
        state.mark_fatal();
    }
    // Shutdown releases every held handshake into the delivery queue, and no
    // reader is left to send it. Counting after shutdown is what makes the
    // metric cover a normal stop and a fatal source error, not only the
    // closed-handle sink error whose queue was already emptied above.
    pipeline.abandon_pending_delivery();
    // The service's learned-state writer flushes after joining this thread:
    // publish the final rank even when the last decisions changed no status.
    pipeline.controller_mut().inner_mut().publish_rank();
    let closed =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.close_from_worker()));
    if closed.is_err() {
        state.mark_fatal();
    }
    state.mark_stopping();
    live.mark_thread_ended();
}

/// Installs the latest published policy snapshot into the running pipeline.
///
/// The clone happens under the live-policy lock and the application happens
/// outside it, so status readers never wait on pipeline work and the packet
/// thread never holds the policy lock while transforming a packet. A newer
/// replace published during the apply is left pending for the next packet.
fn apply_pending_policy<Source, Sink, E>(
    pipeline: &mut Pipeline<
        Source,
        Sink,
        SystemClock,
        LocalMetrics,
        SharedDnsCache,
        AuditController<SelectorController, RollingFileLog, E>,
    >,
    live: &LivePolicyState,
) where
    Source: PacketSource,
    Sink: PacketSink,
    E: EventLogSink,
{
    let Some((generation, version, skipped_rules, rule_counts, policy)) = live.pending() else {
        return;
    };
    // The swap time comes from the packet thread clock, not from the last
    // decision: a config apply can arrive long after the last packet and must
    // not move last_seen backwards or restart dwell at a stale instant. A
    // clock panic leaves the snapshot pending for the next packet instead of
    // claiming it was installed.
    let Some(now) = pipeline.monotonic_now() else {
        return;
    };
    let rules = policy.rule_candidates();
    live.lock().installed = policy.clone();
    pipeline.replace_config(policy.pipeline);
    pipeline
        .controller_mut()
        .inner_mut()
        .replace_rules(policy.selection, rules, now);
    live.mark_applied(generation, version, skipped_rules, rule_counts);
    live.selection.clear_test_override();
}

mod policy;
pub use policy::build_runtime_policy;
#[cfg(test)]
use policy::{exact_domain, selection_policy};

/// Builds the WinDivert filter the production factory opens for a bundle.
///
/// The filter comes from the same [DataPathConfig::config] the factory hands to
/// the adapter, so an opt-in such as `filter.narrow_inbound` cannot be dropped
/// between the configuration bundle and `WinDivertOpen`. Tests use this to
/// prove that the flag reaches the filter builder without a real driver.
#[must_use]
pub fn capture_filter(config: &DataPathConfig) -> String {
    crate::filter::build_filter(&config.config.service)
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

    unsafe fn open(
        &self,
        loader: &Self::Loader,
        config: &DataPathConfig,
        metrics: &LocalMetrics,
    ) -> Result<OpenedAdapter<Self::Source, Self::Sink>, DataPathError> {
        // SAFETY: the caller of DataPathFactory::open promises the loader
        // outlives the adapter; start_with_factory keeps it in DataPath for the
        // whole adapter lifetime and closes the adapter before releasing it.
        let table = unsafe { DataPathLoader::binding(loader) };
        let sink_metrics: Arc<dyn Metrics + Send + Sync> = Arc::new(metrics.clone());
        let filter = capture_filter(config);
        let source = WindowsPacketSource::open_with_filter(
            table,
            &config.config.service,
            filter,
            sink_metrics,
        )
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

    fn close_failed_sticky(&self) -> bool {
        self.sink.close_failed_sticky()
    }

    fn is_open(&self) -> bool {
        self.sink.is_open()
    }

    fn stats(&self) -> Option<AdapterStats> {
        Some(self.sink.stats())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod test_override_tests {
    use super::*;

    #[derive(Debug)]
    struct OpenTestHandle {
        open: AtomicBool,
        close_barrier: Option<Arc<std::sync::Barrier>>,
    }

    impl OpenTestHandle {
        fn open() -> Self {
            Self {
                open: AtomicBool::new(true),
                close_barrier: None,
            }
        }
    }

    impl AdapterHandle for OpenTestHandle {
        fn close(&self) -> CloseOutcome {
            if let Some(barrier) = &self.close_barrier {
                barrier.wait();
                barrier.wait();
            }
            if self.open.swap(false, Ordering::SeqCst) {
                CloseOutcome::Closed
            } else {
                CloseOutcome::AlreadyClosed
            }
        }

        fn is_open(&self) -> bool {
            self.open.load(Ordering::SeqCst)
        }
    }

    fn policy_with_strategy(id: &str) -> RuntimePolicy {
        let strategy = Strategy::tls_record_split(StrategyId::new(id), 5).expect("valid strategy");
        RuntimePolicy {
            pipeline: PipelineConfig {
                strategies: vec![strategy].into(),
                ..PipelineConfig::default()
            },
            selection: SelectionPolicy::default(),
            candidates: BTreeMap::new(),
            rule_index: RuleIndex::default(),
            skipped_rules: Vec::new(),
            quic: None,
        }
    }

    fn control_with_policy(policy: RuntimePolicy) -> (DataPathControl, Arc<LivePolicyState>) {
        let state = Arc::new(DataPathState::new(
            Arc::new(OpenTestHandle::open()),
            LocalMetrics::new(),
        ));
        let live = Arc::new(LivePolicyState::new(policy));
        let control = DataPathControl {
            state,
            policy: Arc::clone(&live),
            resolver: SharedDnsCache::default(),
        };
        (control, live)
    }

    #[test]
    fn recovery_keeps_pause_and_resume_accepted_during_worker_close() {
        for paused in [true, false] {
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let handle = OpenTestHandle {
                close_barrier: Some(Arc::clone(&barrier)),
                ..OpenTestHandle::open()
            };
            let state = Arc::new(DataPathState::new(Arc::new(handle), LocalMetrics::new()));
            if !paused {
                state.pause().unwrap();
            }
            let worker = Arc::clone(&state);
            let thread = std::thread::spawn(move || {
                worker.close_from_worker();
                worker.mark_stopping();
            });
            barrier.wait();
            let result = if paused {
                state.pause()
            } else {
                state.resume()
            };
            barrier.wait();
            thread.join().unwrap();
            result.unwrap();
            state.mark_stopping();
            assert_eq!(state.paused_at_exit.load(Ordering::SeqCst), paused);
        }
    }

    #[test]
    fn recovery_requires_a_finished_worker_and_confirmed_release() {
        let (control, _) = control_with_policy(policy_with_strategy("active"));
        let mut path = DataPath {
            control,
            handle: Some(()),
            thread: Some(std::thread::spawn(std::thread::park)),
            service: ServiceConfig::default(),
        };
        assert!(!path.worker_finished());
        path.thread.as_ref().unwrap().thread().unpark();
        while !path.worker_finished() {
            std::thread::yield_now();
        }
        assert!(!path.can_restart());
        path.control.state.close_from_worker();
        assert!(path.can_restart());
        path.control.state.mark_fatal();
        assert!(!path.can_restart());
        path.stop();
        assert!(!path.worker_finished());
    }

    #[test]
    fn recovery_reopens_once_after_watchdog_and_honours_stop() {
        struct TestLoader(Arc<AtomicBool>);
        impl Drop for TestLoader {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        impl DataPathLoader for TestLoader {
            unsafe fn binding(&self) -> crate::divert::WinDivertBinding {
                unreachable!("no native driver")
            }
        }

        struct EndOfCapture;
        impl PacketSource for EndOfCapture {
            type Error = DivertError;

            fn recv(&mut self) -> Result<Option<adpi_model::PacketRecord>, Self::Error> {
                Ok(None)
            }
        }

        #[derive(Default)]
        struct TestFactory {
            opens: AtomicUsize,
            loader_dropped: Arc<AtomicBool>,
            fail_close: bool,
        }
        impl DataPathFactory for TestFactory {
            type Loader = TestLoader;
            type Source = EndOfCapture;
            type Sink = adpi_core::testing::FakePacketSink;

            fn load(&self, _: &Path) -> Result<TestLoader, DataPathError> {
                Ok(TestLoader(Arc::clone(&self.loader_dropped)))
            }

            fn audit_event_log(&self) -> bool {
                false
            }

            unsafe fn open(
                &self,
                _: &TestLoader,
                config: &DataPathConfig,
                _: &LocalMetrics,
            ) -> Result<OpenedAdapter<Self::Source, Self::Sink>, DataPathError> {
                assert_eq!(
                    capture_filter(config),
                    crate::filter::build_filter(&ServiceConfig::default())
                );
                self.opens.fetch_add(1, Ordering::SeqCst);
                if self.fail_close {
                    return Err(DataPathError::Adapter(DivertError::CloseFailed));
                }
                Ok(OpenedAdapter {
                    source: EndOfCapture,
                    sink: Self::Sink::new(),
                    handle: Arc::new(OpenTestHandle::open()),
                })
            }
        }

        let factory = TestFactory::default();
        let (control, live) = control_with_policy(policy_with_strategy("active"));
        control.set_policy_snapshot_version(Some(7));
        control.pause().unwrap();
        let worker = Arc::clone(&control.state);
        let mut path = DataPath {
            control: control.clone(),
            handle: Some(TestLoader(Arc::new(AtomicBool::new(false)))),
            thread: Some(std::thread::spawn(move || {
                assert_eq!(worker.handle.close(), CloseOutcome::Closed);
                assert_eq!(worker.close_from_worker(), CloseOutcome::AlreadyClosed);
                worker.mark_stopping();
            })),
            service: ServiceConfig::default(),
        };
        while !path.worker_finished() {
            std::thread::yield_now();
        }
        let mut config = DataPathConfig {
            config: ConfigBundle::from_toml_strs("version = 1", "version = 1", "version = 1")
                .unwrap(),
            install_root: PathBuf::new(),
            log_dir: std::env::temp_dir(),
            learned: None,
        };
        let failing = TestFactory {
            fail_close: true,
            ..TestFactory::default()
        };
        assert!(matches!(
            start_with_factory(&failing, config.clone(), LocalMetrics::new()),
            Err(DataPathError::CloseFailed)
        ));
        assert!(!failing.loader_dropped.load(Ordering::SeqCst));

        let interrupted = TestFactory::default();
        let cancelled = || interrupted.opens.load(Ordering::SeqCst) != 0;
        assert!(matches!(
            start_component(
                &interrupted,
                config.clone(),
                LocalMetrics::new(),
                Some((&control, &cancelled))
            ),
            Err(DataPathError::Stopped)
        ));
        assert!(interrupted.loader_dropped.load(Ordering::SeqCst));
        config.config.service.filter.narrow_inbound = true;
        let mut restart = |stop: bool| {
            path.restart_after_failure_with_factory(
                &factory,
                config.clone(),
                LocalMetrics::new(),
                &|| stop,
            )
            .unwrap()
        };
        assert!(!restart(true));
        assert_eq!(factory.opens.load(Ordering::SeqCst), 0);
        assert!(restart(false));
        assert_eq!(factory.opens.load(Ordering::SeqCst), 1);
        assert!(path.is_paused());
        assert!(Arc::ptr_eq(
            &live.selection,
            &path.control.selection_runtime()
        ));
        assert!(Arc::ptr_eq(
            &control.state.observation_interrupt,
            &path.control.state.observation_interrupt
        ));
        assert_eq!(path.control.policy_snapshot().version, Some(7));
        assert!(path
            .policy()
            .pipeline
            .strategies
            .get(&StrategyId::new("active"))
            .is_some());
        path.stop();
    }

    #[test]
    fn recovery_preserves_the_installed_policy_while_a_newer_one_is_pending() {
        let (control, live) = control_with_policy(policy_with_strategy("active"));
        control.set_policy_snapshot_version(Some(7));
        {
            let mut desired = live.lock();
            desired.generation += 1;
            desired.policy = policy_with_strategy("pending");
            desired.version = Some(8);
        }
        let restored = live.for_restart();
        let installed = restored.lock();
        assert_eq!(installed.version, Some(7));
        assert!(installed
            .policy
            .pipeline
            .strategies
            .get(&StrategyId::new("active"))
            .is_some());
        assert!(Arc::ptr_eq(&live.selection, &restored.selection));
    }

    #[test]
    fn a_network_signal_is_consumed_once_by_the_packet_loop() {
        let (control, _) = control_with_policy(policy_with_strategy("tls_split"));
        let signal = control.observation_interrupt();
        use crate::service::NetworkEvent;
        let events = crate::service::NetworkEvents::default();
        events.watch(signal);
        let now = Instant::now();
        assert_eq!(control.state.observation_interrupt.take(), None);
        events.signal(NetworkEvent::NetworkChanged, now);
        assert_eq!(
            control.state.observation_interrupt.take(),
            Some(ObservationAction::CancelPending)
        );
        assert_eq!(
            events.take_due(now + Duration::from_secs(2)),
            Some(NetworkEvent::NetworkChanged)
        );
        assert_eq!(
            control.state.observation_interrupt.take(),
            Some(ObservationAction::NewNetwork)
        );
        assert_eq!(control.state.observation_interrupt.take(), None);
        assert!(control.is_open());
    }

    #[test]
    fn test_override_validates_state_strategy_and_clears_on_pause_stop_and_replace() {
        let policy = policy_with_strategy("tls_split");
        let (control, live) = control_with_policy(policy.clone());
        let domain = DomainName::parse("youtube.com").expect("valid");
        assert_eq!(control.enabled_strategies(), vec!["tls_split".to_owned()]);

        control
            .set_test_override("youtube.com", "tls_split", Duration::from_secs(10))
            .expect("enabled strategy accepted");
        assert_eq!(
            live.selection
                .active_override_for(&domain, Duration::from_secs(1)),
            Some(adpi_model::Decision::Apply(StrategyId::new("tls_split")))
        );

        assert!(matches!(
            control.set_test_override("youtube.com", "disabled_strat", Duration::from_secs(10)),
            Err(DataPathError::InvalidTestOverride(_))
        ));
        assert!(matches!(
            control.set_test_override("youtube.com", "direct", Duration::from_secs(0)),
            Err(DataPathError::InvalidTestOverride(_))
        ));
        assert!(matches!(
            control.set_test_override("youtube.com", "direct", Duration::from_secs(16)),
            Err(DataPathError::InvalidTestOverride(_))
        ));

        control.pause().expect("pause succeeds");
        assert_eq!(
            live.selection
                .active_override_for(&domain, Duration::from_secs(1)),
            None,
            "pause must clear active test override"
        );
        assert!(matches!(
            control.set_test_override("youtube.com", "direct", Duration::from_secs(5)),
            Err(DataPathError::Paused)
        ));

        control.resume().expect("resume succeeds");
        control
            .set_test_override("youtube.com", "direct", Duration::from_secs(5))
            .expect("direct accepted after resume");
        assert_eq!(
            live.selection
                .active_override_for(&domain, Duration::from_secs(1)),
            Some(adpi_model::Decision::Direct)
        );

        // replace_policy must clear any active override even before packet-thread ack.
        let replacement = policy_with_strategy("tls_fake_sni");
        let _ = control.replace_policy(replacement, Some(2));
        assert_eq!(
            live.selection
                .active_override_for(&domain, Duration::from_secs(1)),
            None,
            "replace_policy must clear active test override"
        );

        // DataPath::stop clears active override and rejects further overrides.
        let (stop_control, stop_live) = control_with_policy(policy);
        stop_control
            .set_test_override("youtube.com", "tls_split", Duration::from_secs(5))
            .expect("set before stop");
        let mut datapath: DataPath<()> = DataPath {
            control: stop_control.clone(),
            handle: None,
            thread: None,
            service: ServiceConfig::default(),
        };
        datapath.stop();
        assert_eq!(
            stop_live
                .selection
                .active_override_for(&domain, Duration::from_secs(1)),
            None,
            "DataPath::stop must clear active test override"
        );
        assert!(matches!(
            stop_control.set_test_override("youtube.com", "direct", Duration::from_secs(5)),
            Err(DataPathError::Stopped)
        ));
    }
}
