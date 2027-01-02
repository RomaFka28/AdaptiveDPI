//! Runtime policy and strategy registry builder.

use super::{
    quic_capture_enabled, voice_capture_enabled, BreakerConfig, CompositeProfile, ConfigBundle,
    DataPathError, DomainExclusion, DomainName, DomainRule, Duration, FakeTlsOptions,
    FakeTlsProfile, Ipv4Cidr, PipelineConfig, QuicAction, QuicFakeProfile, QuicMode,
    QuicPipelineConfig, RuleAction, RuleCandidates, RuleIndex, RuntimePolicy, SelectionPolicy,
    ServiceConfig, Strategy, StrategyConfig, StrategyId, StrategyProfile, StrategyStep,
    TlsRecordSplitProfile, TlsSplitPosition, VoiceFakeProfile, DEFAULT_FLOW_TTL,
    DEFAULT_MAX_SWITCHES_PER_HOUR, DEFAULT_MIN_DWELL, MAX_PROBES_PER_DOMAIN_PER_HOUR,
};
use adpi_core::decision::UdpSilenceConfig;
use adpi_core::rules::zone_group_domain;
use adpi_strategies::AutoTtl;
use std::collections::{BTreeMap, BTreeSet};

/// Builds the runtime policy snapshot from a validated bundle.
///
/// Only enabled strategies are constructed. A strategy id this build cannot
/// implement, a missing parameter or an out-of-range value is a clear
/// [DataPathError::Policy] error: silently dropping a strategy would change
/// traffic without telling the operator. Exact domains, leading-wildcard
/// suffixes and IPv4 CIDR rules are all represented by the selector without
/// enumerating DNS. Only a rule this build genuinely cannot compile (an
/// unknown candidate, an excluded allow, a malformed pattern) is recorded in
/// [RuntimePolicy::skipped_rules] and stays direct, which never widens capture
/// or transformation.
///
/// # Errors
///
/// Returns [DataPathError::Policy] when an enabled strategy cannot be built.
///
/// service.limits.auto_switch is deliberately not applied here: see
/// [RuntimePolicy]. The selector always keeps its adaptive policy, but outcome
/// recording stays behind the explicit admin gate on [super::DataPathControl].
pub fn build_runtime_policy(bundle: &ConfigBundle) -> Result<RuntimePolicy, DataPathError> {
    let service = &bundle.service;
    let strategies = build_strategy_registry(&bundle.strategies)?;
    let mut skipped_rules = Vec::new();
    let candidates = build_candidates(&bundle.domains, &strategies, &mut skipped_rules);
    let rule_index = build_rule_index(&bundle.domains, &strategies, &mut skipped_rules);
    let quic = build_quic_policy(service, &candidates, &rule_index);
    Ok(RuntimePolicy {
        pipeline: PipelineConfig {
            // The only pipeline fields with an exact configuration
            // counterpart. Flow capacity and TTL keep their documented
            // defaults: queue capacity and queue wait are driver-queue limits,
            // not flow-table limits, and mapping them here would silently
            // change semantics.
            handshake_budget: Duration::from_micros(service.limits.handshake_budget_micros),
            max_data_packets: service.limits.max_data_packets,
            // The bound is stored with the passive configuration; the
            // pipeline asks the controller whether the passive path is active
            // and otherwise keeps flow_ttl, including after a runtime
            // auto_switch toggle.
            // The bound is stored whenever passive failover is configured;
            // the controller decides at read time whether the passive path is
            // active, so a runtime auto_switch toggle works both ways.
            handshake_outcome_timeout: effective_passive_failover(service)
                .then(|| {
                    Duration::from_secs(u64::from(service.limits.passive_failover_timeout_secs))
                })
                .map(|timeout| timeout.min(DEFAULT_FLOW_TTL)),
            strategies: strategies.into(),
            // Both the startup pipeline and the hot-reload path consume only
            // policy.pipeline, so the opt-in settings must live here too. The
            // RuntimePolicy field below is the same value for diagnostics and
            // the status snapshot.
            quic: quic.clone(),
            drop_injected_rst: service.filter.drop_injected_rst,
            udp_silence: service
                .quic
                .udp_silence_icmp
                .then(UdpSilenceConfig::default),
            ..PipelineConfig::default()
        },
        selection: selection_policy(service),
        candidates,
        rule_index,
        skipped_rules,
        quic,
    })
}

/// Resolves the effective passive-failover switch.
///
/// The legacy [limits] value, when explicitly present, is authoritative for
/// backwards compatibility; otherwise the P4 [learning] default applies.
pub(super) fn effective_passive_failover(service: &ServiceConfig) -> bool {
    // An explicit legacy false is the kill switch and always wins; otherwise
    // the P4 [learning] switch decides.
    if service.limits.passive_failover == Some(false) {
        return false;
    }
    service.learning.passive_failover
}

/// Maps the validated service limits onto the selector policy.
pub(super) fn selection_policy(service: &ServiceConfig) -> SelectionPolicy {
    let safe_cooldown = BreakerConfig::default().cooldown;
    SelectionPolicy {
        // Hard safety bounds independent of validation: even a config that
        // bypassed validate_bundle cannot raise switches above 6/hour, lower
        // dwell below 60 s or shorten the breaker cooldown below 60 s.
        min_dwell: Duration::from_secs(service.limits.min_dwell_seconds).max(DEFAULT_MIN_DWELL),
        max_switches_per_domain_per_hour: service
            .limits
            .max_switches_per_domain_per_hour
            .min(DEFAULT_MAX_SWITCHES_PER_HOUR),
        max_probes_per_domain_per_hour: service
            .limits
            .max_probes_per_domain_per_hour
            .min(MAX_PROBES_PER_DOMAIN_PER_HOUR),
        // P4: passive failover is default for allowlist rules. Only an
        // explicit legacy false wins (kill switch), so an operator who
        // disabled it before the upgrade is not silently opted in.
        passive_failover: effective_passive_failover(service),
        breaker: BreakerConfig {
            failures: service.breaker.failures,
            window: Duration::from_secs(service.breaker.window_seconds),
            cooldown: Duration::from_secs(service.breaker.cooldown_seconds).max(safe_cooldown),
            ..BreakerConfig::default()
        },
        ..SelectionPolicy::default()
    }
}

/// Builds every enabled strategy and keeps the pipeline non-empty.
pub(super) fn build_strategy_registry(
    configs: &[StrategyConfig],
) -> Result<Vec<Strategy>, DataPathError> {
    let mut strategies = Vec::new();
    for config in configs.iter().filter(|config| config.enabled) {
        strategies.push(build_strategy(config)?);
    }
    if strategies.is_empty() {
        strategies.push(Strategy::direct());
    }
    Ok(strategies)
}

/// Constructs one strategy from its flat parameters or typed steps.
pub(super) fn build_strategy(config: &StrategyConfig) -> Result<Strategy, DataPathError> {
    let strategy = if config.steps.is_some() {
        build_composite_strategy(config)?
    } else {
        let params = ParameterSet::strategy(config);
        match config.id.as_str() {
            // Both ids share one wire transform; the profile reads disorder (and
            // the rest of the split parameters) from the strategy table.
            "tls_split" | "tls_multidisorder" => {
                build_tls_record_split_strategy(&params, config.id.clone())?
            }
            "http_host_split" => {
                let offset = usize_parameter(&params, "split_offset")?;
                Strategy::tcp_split(config.id.clone(), offset)
                    .map_err(|error| profile_error(&params.owner, error))?
            }
            "tls_fake_sni" => build_fake_tls_strategy(&params, config.id.clone())?,
            "tls_hostfakesplit" => build_hostfakesplit_strategy(&params, config.id.clone())?,
            "tls_syndata" => build_syndata_strategy(config, &params)?,
            "direct" => Strategy::direct(),
            other => {
                return Err(policy_error(format!(
                    "strategy {other} is enabled in strategies.toml but this build has no implementation for it"
                )));
            }
        }
    };
    Ok(strategy.with_window_size(config.window_size))
}

/// Builds a composed profile from its typed steps.
///
/// This mirrors validation exactly: a steps list cannot be empty, cannot be
/// combined with legacy parameters, cannot repeat a step kind, and only names
/// parameters of the step that owns them. The builder runs on its own so a
/// caller that skipped validation still gets a clear policy error instead of a
/// silently ignored parameter.
pub(super) fn build_composite_strategy(config: &StrategyConfig) -> Result<Strategy, DataPathError> {
    if !config.parameters.is_empty() {
        return Err(policy_error(format!(
            "strategy {} mixes typed steps with legacy [strategies.parameters]; keep only one form",
            config.id
        )));
    }
    let steps = config.steps.as_deref().unwrap_or_default();
    if steps.is_empty() {
        return Err(policy_error(format!(
            "strategy {} declares an empty steps list; add a fake step, a split step or both",
            config.id
        )));
    }

    let mut fake: Option<FakeTlsProfile> = None;
    let mut split: Option<TlsRecordSplitProfile> = None;
    let mut hostfakesplit: Option<adpi_strategies::HostFakeSplitProfile> = None;
    let mut syndata: Option<adpi_strategies::SynDataProfile> = None;
    let mut udplen: Option<adpi_strategies::UdpLenProfile> = None;
    let mut ipfrag: Option<adpi_strategies::IpFragProfile> = None;
    for (index, step) in steps.iter().enumerate() {
        let params = ParameterSet::step(config, step, index);
        reject_unknown_step_parameters(&params, step.kind.as_str())?;
        match step.kind.as_str() {
            "fake" => {
                if fake.is_some() {
                    return Err(duplicate_step(&params));
                }
                if hostfakesplit.is_some()
                    || syndata.is_some()
                    || udplen.is_some()
                    || ipfrag.is_some()
                {
                    return Err(policy_error(format!(
                        "{} cannot combine fake with hostfakesplit, syndata, udplen or ipfrag",
                        params.owner
                    )));
                }
                fake = Some(build_fake_step(&params)?);
            }
            "split" => {
                if split.is_some() {
                    return Err(duplicate_step(&params));
                }
                if hostfakesplit.is_some()
                    || syndata.is_some()
                    || udplen.is_some()
                    || ipfrag.is_some()
                {
                    return Err(policy_error(format!(
                        "{} cannot combine split with hostfakesplit, syndata, udplen or ipfrag",
                        params.owner
                    )));
                }
                split = Some(build_split_step(&params)?);
            }
            "hostfakesplit" => {
                if hostfakesplit.is_some() {
                    return Err(duplicate_step(&params));
                }
                if split.is_some()
                    || fake.is_some()
                    || syndata.is_some()
                    || udplen.is_some()
                    || ipfrag.is_some()
                {
                    return Err(policy_error(format!(
                        "{} cannot combine hostfakesplit with other steps",
                        params.owner
                    )));
                }
                hostfakesplit = Some(build_hostfakesplit_step(&params)?);
            }
            "syndata" => {
                if syndata.is_some() {
                    return Err(duplicate_step(&params));
                }
                if split.is_some()
                    || fake.is_some()
                    || hostfakesplit.is_some()
                    || udplen.is_some()
                    || ipfrag.is_some()
                {
                    return Err(policy_error(format!(
                        "{} cannot combine syndata with other steps",
                        params.owner
                    )));
                }
                syndata = Some(build_syndata_step(config, &params)?);
            }
            "udplen" => {
                if udplen.is_some() {
                    return Err(duplicate_step(&params));
                }
                if split.is_some()
                    || fake.is_some()
                    || hostfakesplit.is_some()
                    || syndata.is_some()
                    || ipfrag.is_some()
                {
                    return Err(policy_error(format!(
                        "{} cannot combine udplen with other steps",
                        params.owner
                    )));
                }
                let increment = usize_parameter(&params, "increment")?;
                let profile =
                    if let Some(max_mtu) = optional_integer_parameter(&params, "max_mtu")? {
                        let max_mtu = usize::try_from(max_mtu).map_err(|_| {
                            policy_error(format!("{} max_mtu is invalid", params.owner))
                        })?;
                        adpi_strategies::UdpLenProfile::with_max_mtu(increment, max_mtu)
                    } else {
                        adpi_strategies::UdpLenProfile::new(increment)
                    }
                    .map_err(|error| profile_error(&params.owner, error))?;
                udplen = Some(profile);
            }
            "ipfrag" => {
                if ipfrag.is_some() {
                    return Err(duplicate_step(&params));
                }
                if split.is_some()
                    || fake.is_some()
                    || hostfakesplit.is_some()
                    || syndata.is_some()
                    || udplen.is_some()
                {
                    return Err(policy_error(format!(
                        "{} cannot combine ipfrag with other steps",
                        params.owner
                    )));
                }
                let pos_tcp = optional_integer_parameter(&params, "pos_tcp")?
                    .map(usize::try_from)
                    .transpose()
                    .map_err(|_| policy_error(format!("{} pos_tcp is invalid", params.owner)))?;
                let pos_udp = optional_integer_parameter(&params, "pos_udp")?
                    .map(usize::try_from)
                    .transpose()
                    .map_err(|_| policy_error(format!("{} pos_udp is invalid", params.owner)))?;
                let disorder = optional_boolean_parameter(&params, "disorder")?;
                let profile = adpi_strategies::IpFragProfile::new(pos_tcp, pos_udp, disorder)
                    .map_err(|error| profile_error(&params.owner, error))?;
                ipfrag = Some(profile);
            }
            other => {
                return Err(policy_error(format!(
                    "{} has unknown step kind {other:?}; expected fake, split, hostfakesplit, syndata, udplen or ipfrag",
                    params.owner
                )));
            }
        }
    }

    if let Some(hfs) = hostfakesplit {
        return Ok(Strategy::new(
            config.id.clone(),
            StrategyProfile::HostFakeSplit(hfs),
        ));
    }
    if let Some(syn) = syndata {
        return Ok(Strategy::new(
            config.id.clone(),
            StrategyProfile::SynData(syn),
        ));
    }
    if let Some(profile) = udplen {
        return Ok(Strategy::new(
            config.id.clone(),
            StrategyProfile::UdpLen(profile),
        ));
    }
    if let Some(profile) = ipfrag {
        return Ok(Strategy::new(
            config.id.clone(),
            StrategyProfile::IpFrag(profile),
        ));
    }

    let profile = CompositeProfile::new(fake, split)
        .map_err(|error| profile_error(&format!("strategy {}", config.id), error))?;
    Ok(Strategy::new(
        config.id.clone(),
        StrategyProfile::Composite(profile),
    ))
}

pub(super) fn duplicate_step(params: &ParameterSet<'_>) -> DataPathError {
    policy_error(format!(
        "{} repeats a step kind; at most one of each kind is allowed",
        params.owner
    ))
}

/// Rejects a step parameter that belongs to the other step or does not exist.
///
/// The allowed names come from the configuration validator, so the builder and
/// validation reject the same set from one list.
pub(super) fn reject_unknown_step_parameters(
    params: &ParameterSet<'_>,
    kind: &str,
) -> Result<(), DataPathError> {
    let Some(allowed) = adpi_config::strategy_step_parameter_names(kind) else {
        return Err(policy_error(format!(
            "{} has unknown step kind {kind:?}; expected fake, split or hostfakesplit",
            params.owner
        )));
    };
    for name in params.parameters.keys() {
        if !allowed.contains(&name.as_str()) {
            return Err(policy_error(format!(
                "{} parameter {name} is not supported by a {kind} step; expected {}",
                params.owner,
                allowed.join(", ")
            )));
        }
    }
    Ok(())
}

/// Builds the fake step. Split parameters are rejected before this function
/// runs; the constructed profile therefore has no real split.
pub(super) fn build_fake_step(params: &ParameterSet<'_>) -> Result<FakeTlsProfile, DataPathError> {
    reject_fake_sni_conflicts(params)?;
    let host = match optional_domain_parameter(params, "sni")? {
        Some(sni) => sni,
        None => domain_parameter(params, "fake_host")?,
    };
    let repeats = optional_integer_parameter(params, "repeats")?.unwrap_or(1);
    let repeats = u8::try_from(repeats).map_err(|_| {
        policy_error(format!(
            "{} parameter repeats does not fit a byte",
            params.owner
        ))
    })?;
    let seq_offset = optional_integer_parameter(params, "seq_offset")?.unwrap_or(0);
    let seq_offset = u32::try_from(seq_offset).map_err(|_| {
        policy_error(format!(
            "{} parameter seq_offset does not fit 32 bits",
            params.owner
        ))
    })?;
    let ack_offset = optional_signed_integer_parameter(params, "ack_offset")?.unwrap_or(0);
    let ack_offset = i32::try_from(ack_offset).map_err(|_| {
        policy_error(format!(
            "{} parameter ack_offset does not fit 32 bits",
            params.owner
        ))
    })?;
    let tcp_ts_offset = optional_signed_integer_parameter(params, "tcp_ts_offset")?.unwrap_or(0);
    let tcp_ts_offset = i32::try_from(tcp_ts_offset).map_err(|_| {
        policy_error(format!(
            "{} parameter tcp_ts_offset does not fit 32 bits",
            params.owner
        ))
    })?;
    let tcp_seq_offset = optional_signed_integer_parameter(params, "tcp_seq_offset")?
        .map(|value| {
            i32::try_from(value).map_err(|_| {
                policy_error(format!(
                    "{} parameter tcp_seq_offset does not fit 32 bits",
                    params.owner
                ))
            })
        })
        .transpose()?;
    let tcp_flags_unset_ack = optional_boolean_parameter(params, "tcp_flags_unset_ack")?;
    let template = fake_template_parameter(params)?;
    FakeTlsProfile::with_options(FakeTlsOptions {
        sni: host,
        ttl: u8_parameter(params, "ttl")?,
        repeats,
        seq_offset,
        split_at: 0,
        split_positions: Vec::new(),
        disorder: false,
        seqovl: 0,
        rnd: optional_boolean_parameter(params, "rnd")?,
        dupsid: optional_boolean_parameter(params, "dupsid")?,
        rndsni: domain_list_parameter(params, "rndsni")?,
        tcp_md5: optional_boolean_parameter(params, "tcp_md5")?,
        tcp_ts_up: optional_boolean_parameter(params, "tcp_ts_up")?,
        ack_offset,
        ip_id_zero: optional_boolean_parameter(params, "ip_id_zero")?,
        badsum: optional_boolean_parameter(params, "badsum")?,
        auto_ttl: auto_ttl_parameter(params)?,
        tcp_ts_offset,
        tcp_seq_offset,
        tcp_flags_unset_ack,
        template,
    })
    .map_err(|error| profile_error(&params.owner, error))
}

/// Builds the split step, including the M5 disorder/seqovl pair.
pub(super) fn build_split_step(
    params: &ParameterSet<'_>,
) -> Result<TlsRecordSplitProfile, DataPathError> {
    let split_positions = split_positions_parameter(params, "split_positions")?;
    let profile = if split_positions.is_empty() {
        let offset = usize_parameter(params, "split_offset")?;
        TlsRecordSplitProfile::new(offset)
    } else {
        reject_both_split_forms(params)?;
        TlsRecordSplitProfile::with_positions(split_positions)
    }
    .map_err(|error| profile_error(&params.owner, error))?;
    let randomize = optional_boolean_parameter(params, "randomize_split")?;
    let seqovl_pattern = seqovl_pattern_parameter(params)?;
    profile
        .with_desync(
            optional_boolean_parameter(params, "disorder")?,
            seqovl_parameter(params)?,
        )
        .and_then(|profile| profile.with_seqovl_pattern(seqovl_pattern))
        .and_then(|profile| profile.with_randomize(randomize))
        .map_err(|error| profile_error(&params.owner, error))
}

fn seqovl_pattern_parameter(
    params: &ParameterSet<'_>,
) -> Result<adpi_strategies::SeqOvlPattern, DataPathError> {
    let Some(value) = params.parameters.get("seqovl_pattern") else {
        return Ok(adpi_strategies::SeqOvlPattern::Real);
    };
    let Some(name) = value.as_str() else {
        return Err(policy_error(format!(
            "{} parameter seqovl_pattern must be a string",
            params.owner
        )));
    };
    adpi_strategies::SeqOvlPattern::from_name(name).ok_or_else(|| {
        policy_error(format!(
            "{} parameter seqovl_pattern has unknown value {name:?}; expected one of {}",
            params.owner,
            adpi_strategies::SeqOvlPattern::NAMES.join(", ")
        ))
    })
}

fn optional_split_position_parameter(
    params: &ParameterSet<'_>,
    name: &str,
) -> Result<Option<TlsSplitPosition>, DataPathError> {
    let Some(value) = params.parameters.get(name) else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return Err(policy_error(format!(
            "{} parameter {name} must be a split position string",
            params.owner
        )));
    };
    TlsSplitPosition::from_name(text).map(Some).ok_or_else(|| {
        policy_error(format!(
            "{} parameter {name} has unknown split position {text:?}",
            params.owner
        ))
    })
}

fn build_hostfakesplit_step(
    params: &ParameterSet<'_>,
) -> Result<adpi_strategies::HostFakeSplitProfile, DataPathError> {
    let altorder = optional_integer_parameter(params, "altorder")?.unwrap_or(0);
    let altorder = u8::try_from(altorder).map_err(|_| {
        policy_error(format!(
            "{} parameter altorder must be 0 or 1",
            params.owner
        ))
    })?;
    let ack_offset = optional_signed_integer_parameter(params, "ack_offset")?.unwrap_or(0);
    let ack_offset = i32::try_from(ack_offset).map_err(|_| {
        policy_error(format!(
            "{} parameter ack_offset does not fit 32 bits",
            params.owner
        ))
    })?;
    adpi_strategies::HostFakeSplitProfile::new(adpi_strategies::HostFakeSplitOptions {
        fake_host: domain_parameter(params, "fake_host")?,
        ttl: u8_parameter(params, "ttl")?,
        auto_ttl: auto_ttl_parameter(params)?,
        midhost: optional_split_position_parameter(params, "midhost")?,
        disorder_after: optional_boolean_parameter(params, "disorder_after")?,
        altorder,
        nofake2: optional_boolean_parameter(params, "nofake2")?,
        badsum: optional_boolean_parameter(params, "badsum")?,
        tcp_md5: optional_boolean_parameter(params, "tcp_md5")?,
        ip_id_zero: optional_boolean_parameter(params, "ip_id_zero")?,
        ack_offset,
    })
    .map_err(|error| profile_error(&params.owner, error))
}

fn build_hostfakesplit_strategy(
    params: &ParameterSet<'_>,
    id: StrategyId,
) -> Result<Strategy, DataPathError> {
    let profile = build_hostfakesplit_step(params)?;
    Ok(Strategy::new(id, StrategyProfile::HostFakeSplit(profile)))
}

fn build_syndata_step(
    config: &StrategyConfig,
    params: &ParameterSet<'_>,
) -> Result<adpi_strategies::SynDataProfile, DataPathError> {
    if config.risk != adpi_config::RiskLevel::High {
        return Err(policy_error(format!(
            "{} requires risk = \"high\" for syndata",
            params.owner
        )));
    }
    let fake_host = optional_domain_parameter(params, "fake_host")?;
    let payload_len = optional_integer_parameter(params, "payload_len")?;
    let mut profile = match (fake_host, payload_len) {
        (Some(host), None) => adpi_strategies::SynDataProfile::tls_client_hello(host),
        (None, Some(len)) => {
            let len = usize::try_from(len).map_err(|_| {
                policy_error(format!(
                    "{} parameter payload_len does not fit platform size",
                    params.owner
                ))
            })?;
            adpi_strategies::SynDataProfile::zero(len)
                .map_err(|error| profile_error(&params.owner, error))?
        }
        (Some(_), Some(_)) => {
            return Err(policy_error(format!(
                "{} sets both fake_host and payload_len; keep exactly one",
                params.owner
            )));
        }
        (None, None) => {
            return Err(policy_error(format!(
                "{} requires either fake_host or payload_len",
                params.owner
            )));
        }
    };
    if let Some(max_mtu) = optional_integer_parameter(params, "max_mtu")? {
        let max_mtu = usize::try_from(max_mtu).map_err(|_| {
            policy_error(format!(
                "{} parameter max_mtu does not fit platform size",
                params.owner
            ))
        })?;
        profile = profile
            .with_max_mtu(max_mtu)
            .map_err(|error| profile_error(&params.owner, error))?;
    }
    Ok(profile)
}

fn build_syndata_strategy(
    config: &StrategyConfig,
    params: &ParameterSet<'_>,
) -> Result<Strategy, DataPathError> {
    let profile = build_syndata_step(config, params)?;
    Ok(Strategy::new(
        config.id.clone(),
        StrategyProfile::SynData(profile),
    ))
}

pub(super) fn reject_fake_sni_conflicts(params: &ParameterSet<'_>) -> Result<(), DataPathError> {
    if params.parameters.contains_key("fake_host") && params.parameters.contains_key("sni") {
        return Err(policy_error(format!(
            "{} sets both fake_host and sni; keep exactly one",
            params.owner
        )));
    }
    if params.parameters.contains_key("sni") && params.parameters.contains_key("rndsni") {
        return Err(policy_error(format!(
            "{} sets both sni and rndsni; keep exactly one fake SNI source",
            params.owner
        )));
    }
    Ok(())
}

/// Parameter map plus the owner label used in operator-facing errors.
///
/// Legacy profiles read [StrategyConfig::parameters]; a composed profile reads
/// one step's parameters. Both paths share these readers so validation and the
/// runtime cannot drift apart.
pub(super) struct ParameterSet<'a> {
    pub(super) owner: String,
    pub(super) parameters: &'a adpi_config::StrategyParameters,
}

impl<'a> ParameterSet<'a> {
    pub(super) fn strategy(config: &'a StrategyConfig) -> Self {
        Self {
            owner: format!("strategy {}", config.id),
            parameters: &config.parameters,
        }
    }

    pub(super) fn step(config: &StrategyConfig, step: &'a StrategyStep, index: usize) -> Self {
        Self {
            owner: format!("strategy {} step {index} ({})", config.id, step.kind),
            parameters: &step.parameters,
        }
    }
}

/// Builds the TLS record split profile, including opt-in desync parameters.
///
/// `disorder` and `seqovl` map onto the profile so the builder rejects an
/// invalid overlap exactly like validation does; defaults keep the emitted
/// bytes identical to the earlier split.
pub(super) fn build_tls_record_split_strategy(
    params: &ParameterSet<'_>,
    id: StrategyId,
) -> Result<Strategy, DataPathError> {
    let profile = build_split_step(params)?;
    Ok(Strategy::new(id, StrategyProfile::TlsRecordSplit(profile)))
}

/// Builds the fake TLS profile from every supported parameter.
///
/// split_positions and split_offset are mutually exclusive; split_at stays 0
/// when semantic positions are present. The caller supplies an already
/// validated bundle, and the mapping below fails closed instead of silently
/// dropping a parameter this build cannot honour.
pub(super) fn build_fake_tls_strategy(
    params: &ParameterSet<'_>,
    id: StrategyId,
) -> Result<Strategy, DataPathError> {
    reject_fake_sni_conflicts(params)?;
    let host = match optional_domain_parameter(params, "sni")? {
        Some(sni) => sni,
        None => domain_parameter(params, "fake_host")?,
    };
    let split_positions = split_positions_parameter(params, "split_positions")?;
    let split_at = if split_positions.is_empty() {
        match optional_integer_parameter(params, "split_offset")? {
            Some(0) => {
                return Err(policy_error(format!(
                    "{} parameter split_offset must be between 1 and {} when present",
                    params.owner,
                    adpi_strategies::TlsRecordSplitProfile::MAX_SPLIT_AT
                )));
            }
            Some(split_at) => usize::try_from(split_at).map_err(|_| {
                policy_error(format!(
                    "{} parameter split_offset does not fit the platform size",
                    params.owner
                ))
            })?,
            None => 0,
        }
    } else {
        reject_both_split_forms(params)?;
        0
    };
    let repeats = optional_integer_parameter(params, "repeats")?.unwrap_or(1);
    let seq_offset = optional_integer_parameter(params, "seq_offset")?.unwrap_or(0);
    let repeats = u8::try_from(repeats).map_err(|_| {
        policy_error(format!(
            "{} parameter repeats does not fit a byte",
            params.owner
        ))
    })?;
    let seq_offset = u32::try_from(seq_offset).map_err(|_| {
        policy_error(format!(
            "{} parameter seq_offset does not fit 32 bits",
            params.owner
        ))
    })?;
    let ack_offset = optional_signed_integer_parameter(params, "ack_offset")?.unwrap_or(0);
    let ack_offset = i32::try_from(ack_offset).map_err(|_| {
        policy_error(format!(
            "{} parameter ack_offset does not fit 32 bits",
            params.owner
        ))
    })?;
    let tcp_ts_offset = optional_signed_integer_parameter(params, "tcp_ts_offset")?.unwrap_or(0);
    let tcp_ts_offset = i32::try_from(tcp_ts_offset).map_err(|_| {
        policy_error(format!(
            "{} parameter tcp_ts_offset does not fit 32 bits",
            params.owner
        ))
    })?;
    let tcp_seq_offset = optional_signed_integer_parameter(params, "tcp_seq_offset")?
        .map(|value| {
            i32::try_from(value).map_err(|_| {
                policy_error(format!(
                    "{} parameter tcp_seq_offset does not fit 32 bits",
                    params.owner
                ))
            })
        })
        .transpose()?;
    let tcp_flags_unset_ack = optional_boolean_parameter(params, "tcp_flags_unset_ack")?;
    let seqovl = seqovl_parameter(params)?;
    if seqovl > 0 && split_at == 0 && split_positions.is_empty() {
        return Err(policy_error(format!(
            "{} parameter seqovl requires split_offset or split_positions",
            params.owner
        )));
    }

    let options = FakeTlsOptions {
        sni: host,
        ttl: u8_parameter(params, "ttl")?,
        repeats,
        seq_offset,
        split_at,
        split_positions,
        disorder: optional_boolean_parameter(params, "disorder")?,
        seqovl,
        rnd: optional_boolean_parameter(params, "rnd")?,
        dupsid: optional_boolean_parameter(params, "dupsid")?,
        rndsni: domain_list_parameter(params, "rndsni")?,
        tcp_md5: optional_boolean_parameter(params, "tcp_md5")?,
        tcp_ts_up: optional_boolean_parameter(params, "tcp_ts_up")?,
        ack_offset,
        ip_id_zero: optional_boolean_parameter(params, "ip_id_zero")?,
        badsum: optional_boolean_parameter(params, "badsum")?,
        auto_ttl: auto_ttl_parameter(params)?,
        tcp_ts_offset,
        tcp_seq_offset,
        tcp_flags_unset_ack,
        template: fake_template_parameter(params)?,
    };
    Strategy::fake_tls_with_options(id, options)
        .map_err(|error| profile_error(&params.owner, error))
}

fn fake_template_parameter(
    params: &ParameterSet<'_>,
) -> Result<adpi_strategies::FakeClientHelloTemplate, DataPathError> {
    let Some(value) = params.parameters.get("fake_template") else {
        return Ok(adpi_strategies::FakeClientHelloTemplate::default());
    };
    let name = value.as_str().ok_or_else(|| {
        policy_error(format!(
            "{} parameter fake_template must be a string",
            params.owner
        ))
    })?;
    adpi_strategies::FakeClientHelloTemplate::from_name(name).ok_or_else(|| {
        policy_error(format!(
            "{} parameter fake_template has unknown value '{name}'",
            params.owner
        ))
    })
}

/// Rejects a profile that names both split forms before either is used.
pub(super) fn reject_both_split_forms(params: &ParameterSet<'_>) -> Result<(), DataPathError> {
    if params.parameters.contains_key("split_offset")
        && params.parameters.contains_key("split_positions")
    {
        return Err(policy_error(format!(
            "{} sets both split_offset and split_positions; keep exactly one",
            params.owner
        )));
    }
    Ok(())
}

pub(super) fn profile_error(owner: &str, error: adpi_strategies::ProfileError) -> DataPathError {
    policy_error(format!("{owner} is invalid: {error}"))
}

pub(super) fn policy_error(message: impl Into<String>) -> DataPathError {
    DataPathError::Policy(message.into())
}

/// Reads `seqovl` and rejects values the profile cannot represent.
///
/// Zero means "no overlap" and is the default; the profile also rejects an
/// overlap without a real split.
pub(super) fn seqovl_parameter(params: &ParameterSet<'_>) -> Result<usize, DataPathError> {
    let seqovl = optional_integer_parameter(params, "seqovl")?.unwrap_or(0);
    let seqovl = usize::try_from(seqovl).map_err(|_| {
        policy_error(format!(
            "{} parameter seqovl must not be negative",
            params.owner
        ))
    })?;
    if seqovl > TlsRecordSplitProfile::MAX_SEQOVL {
        return Err(policy_error(format!(
            "{} parameter seqovl must be between 0 and {}",
            params.owner,
            TlsRecordSplitProfile::MAX_SEQOVL
        )));
    }
    Ok(seqovl)
}

pub(super) fn optional_boolean_parameter(
    params: &ParameterSet<'_>,
    name: &str,
) -> Result<bool, DataPathError> {
    let Some(value) = params.parameters.get(name) else {
        return Ok(false);
    };
    value.as_bool().ok_or_else(|| {
        policy_error(format!(
            "{} parameter {name} must be a boolean",
            params.owner
        ))
    })
}

pub(super) fn optional_signed_integer_parameter(
    params: &ParameterSet<'_>,
    name: &str,
) -> Result<Option<i64>, DataPathError> {
    let Some(value) = params.parameters.get(name) else {
        return Ok(None);
    };
    value.as_integer().map(Some).ok_or_else(|| {
        policy_error(format!(
            "{} parameter {name} must be an integer",
            params.owner
        ))
    })
}

const DEFAULT_AUTO_TTL_MIN: u8 = 2;
const DEFAULT_AUTO_TTL_MAX: u8 = 16;
const MAX_AUTO_TTL_MIN: u8 = 16;

fn optional_u8_range_parameter(
    params: &ParameterSet<'_>,
    name: &str,
    min: u8,
    max: u8,
) -> Result<Option<u8>, DataPathError> {
    let Some(raw) = optional_integer_parameter(params, name)? else {
        return Ok(None);
    };
    let Ok(value) = u8::try_from(raw) else {
        return Err(policy_error(format!(
            "{} parameter {name} must be between {min} and {max}, found {raw}",
            params.owner
        )));
    };
    if !(min..=max).contains(&value) {
        return Err(policy_error(format!(
            "{} parameter {name} must be between {min} and {max}, found {value}",
            params.owner
        )));
    }
    Ok(Some(value))
}

pub(super) fn auto_ttl_parameter(
    params: &ParameterSet<'_>,
) -> Result<Option<AutoTtl>, DataPathError> {
    let delta = optional_u8_range_parameter(
        params,
        "auto_ttl_delta",
        1,
        FakeTlsProfile::MAX_AUTO_TTL_DELTA,
    )?;
    let min = optional_u8_range_parameter(params, "auto_ttl_min", 1, MAX_AUTO_TTL_MIN)?;
    let max = optional_u8_range_parameter(params, "auto_ttl_max", 1, FakeTlsProfile::MAX_AUTO_TTL)?;
    let Some(delta) = delta else {
        if min.is_some() || max.is_some() {
            return Err(policy_error(format!(
                "{} sets auto_ttl_min or auto_ttl_max without auto_ttl_delta",
                params.owner
            )));
        }
        return Ok(None);
    };
    let min = min.unwrap_or(DEFAULT_AUTO_TTL_MIN);
    let max = max.unwrap_or(DEFAULT_AUTO_TTL_MAX);
    if min > max {
        return Err(policy_error(format!(
            "{} has auto_ttl_min ({min}) > auto_ttl_max ({max})",
            params.owner
        )));
    }
    Ok(Some(AutoTtl { delta, min, max }))
}

pub(super) fn optional_domain_parameter(
    params: &ParameterSet<'_>,
    name: &str,
) -> Result<Option<DomainName>, DataPathError> {
    let Some(value) = params.parameters.get(name) else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return Err(policy_error(format!(
            "{} parameter {name} must be a domain string",
            params.owner
        )));
    };
    DomainName::parse(text).map(Some).map_err(|error| {
        policy_error(format!(
            "{} parameter {name} is not a valid domain: {error}",
            params.owner
        ))
    })
}

/// Mirrors the validator's rndsni bound.
const MAX_RNDSNI_NAMES: usize = 8;

pub(super) fn domain_list_parameter(
    params: &ParameterSet<'_>,
    name: &str,
) -> Result<Vec<DomainName>, DataPathError> {
    let Some(value) = params.parameters.get(name) else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(policy_error(format!(
            "{} parameter {name} must be an array of domains",
            params.owner
        )));
    };
    if items.is_empty() {
        return Err(policy_error(format!(
            "{} parameter {name} must contain at least one domain",
            params.owner
        )));
    }
    if items.len() > MAX_RNDSNI_NAMES {
        return Err(policy_error(format!(
            "{} parameter {name} accepts at most {MAX_RNDSNI_NAMES} domains, found {}",
            params.owner,
            items.len()
        )));
    }
    let mut domains = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let Some(text) = item.as_str() else {
            return Err(policy_error(format!(
                "{} parameter {name}[{index}] must be a domain string",
                params.owner
            )));
        };
        let domain = DomainName::parse(text).map_err(|error| {
            policy_error(format!(
                "{} parameter {name}[{index}] is not a valid domain: {error}",
                params.owner
            ))
        })?;
        domains.push(domain);
    }
    Ok(domains)
}

pub(super) fn split_positions_parameter(
    params: &ParameterSet<'_>,
    name: &str,
) -> Result<Vec<TlsSplitPosition>, DataPathError> {
    let Some(value) = params.parameters.get(name) else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(policy_error(format!(
            "{} parameter {name} must be an array of split position names",
            params.owner
        )));
    };
    if items.is_empty() {
        return Err(policy_error(format!(
            "{} parameter {name} must list at least one split position",
            params.owner
        )));
    }
    let mut positions = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for (index, item) in items.iter().enumerate() {
        let Some(text) = item.as_str() else {
            return Err(policy_error(format!(
                "{} parameter {name}[{index}] must be a split position string",
                params.owner
            )));
        };
        let Some(position) = TlsSplitPosition::from_name(text) else {
            return Err(policy_error(format!(
                "{} parameter {name}[{index}] has unknown split position {text:?}",
                params.owner
            )));
        };
        if !seen.insert(text) {
            return Err(policy_error(format!(
                "{} parameter {name}[{index}] repeats split position {text}",
                params.owner
            )));
        }
        positions.push(position);
    }
    Ok(positions)
}

pub(super) fn optional_integer_parameter(
    params: &ParameterSet<'_>,
    name: &str,
) -> Result<Option<u64>, DataPathError> {
    let Some(value) = params.parameters.get(name) else {
        return Ok(None);
    };
    let Some(number) = value.as_integer() else {
        return Err(policy_error(format!(
            "{} parameter {name} must be an integer",
            params.owner
        )));
    };
    let number = u64::try_from(number).map_err(|_| {
        policy_error(format!(
            "{} parameter {name} must not be negative",
            params.owner
        ))
    })?;
    Ok(Some(number))
}

pub(super) fn integer_parameter(
    params: &ParameterSet<'_>,
    name: &str,
) -> Result<u64, DataPathError> {
    let Some(value) = params.parameters.get(name) else {
        return Err(policy_error(format!(
            "{} is missing the required parameter {name}",
            params.owner
        )));
    };
    let Some(number) = value.as_integer() else {
        return Err(policy_error(format!(
            "{} parameter {name} must be an integer",
            params.owner
        )));
    };
    u64::try_from(number).map_err(|_| {
        policy_error(format!(
            "{} parameter {name} must not be negative",
            params.owner
        ))
    })
}

pub(super) fn usize_parameter(
    params: &ParameterSet<'_>,
    name: &str,
) -> Result<usize, DataPathError> {
    let value = integer_parameter(params, name)?;
    usize::try_from(value).map_err(|_| {
        policy_error(format!(
            "{} parameter {name} does not fit the platform size",
            params.owner
        ))
    })
}

pub(super) fn u8_parameter(params: &ParameterSet<'_>, name: &str) -> Result<u8, DataPathError> {
    let value = integer_parameter(params, name)?;
    u8::try_from(value).map_err(|_| {
        policy_error(format!(
            "{} parameter {name} is larger than 255",
            params.owner
        ))
    })
}

pub(super) fn domain_parameter(
    params: &ParameterSet<'_>,
    name: &str,
) -> Result<DomainName, DataPathError> {
    let Some(value) = params.parameters.get(name) else {
        return Err(policy_error(format!(
            "{} is missing the required parameter {name}",
            params.owner
        )));
    };
    let Some(text) = value.as_str() else {
        return Err(policy_error(format!(
            "{} parameter {name} must be a domain string",
            params.owner
        )));
    };
    DomainName::parse(text).map_err(|error| {
        policy_error(format!(
            "{} parameter {name} is not a valid domain: {error}",
            params.owner
        ))
    })
}

/// Turns exact allow rules into the selector candidate map.
///
/// Wildcard and IPv4 CIDR allow patterns are skipped here because they are
/// compiled into [RuleIndex] without enumerating DNS. Every exact allow rule is
/// evaluated through [DomainRule::matches], so the rule's own exclusions also
/// remove its candidate. Global exclude rules are applied to the collected
/// exact domains as before: an exclusion always wins over an allow.
pub(super) fn build_candidates(
    rules: &[DomainRule],
    strategies: &[Strategy],
    skipped: &mut Vec<String>,
) -> BTreeMap<DomainName, Vec<StrategyId>> {
    let mut candidates = BTreeMap::new();
    for rule in rules.iter().filter(|rule| rule.action == RuleAction::Allow) {
        if wildcard_suffix(&rule.pattern).is_some() || rule.pattern.contains('/') {
            continue;
        }
        let Some(domain) = exact_domain(&rule.pattern) else {
            skipped.push(format!(
                "{}: rule pattern is not representable by the selector; the affected traffic stays direct",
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
        let enabled = enabled_candidates(rule, strategies, skipped);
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
        // A per-rule exclusion on an exclude rule would carve names back into
        // the allowlist. Validation rejects it; the builder reports it once in
        // build_rule_index and does not apply the rule at all, which stays
        // fail-open.
        if !rule.exclusions.is_empty() {
            continue;
        }
        candidates.retain(|domain, _| !rule.matches(domain));
    }
    candidates
}

/// Compiles wildcard-suffix, IPv4 CIDR and every exclude rule into [RuleIndex].
///
/// A suffix or CIDR allow is represented directly: no DNS name is enumerated
/// and no rule is expanded into the exact map. The rule's own domain exclusions
/// stay attached to a suffix rule and are checked only when that rule matches,
/// so a sibling subdomain keeps its candidate.
///
/// Exclude rules of every kind are compiled into the same index. Lookup checks
/// them before an allow, so an exclude wins independent of file order.
pub(super) fn build_rule_index(
    rules: &[DomainRule],
    strategies: &[Strategy],
    skipped: &mut Vec<String>,
) -> RuleIndex {
    let mut index = RuleIndex::default();
    for rule in rules.iter().filter(|rule| rule.action == RuleAction::Allow) {
        if let Some(suffix) = wildcard_suffix(&rule.pattern) {
            let Ok(apex) = DomainName::parse(suffix) else {
                skipped.push(format!(
                    "{}: wildcard suffix is not a valid domain; the affected subdomains stay direct",
                    rule.pattern
                ));
                continue;
            };
            let Some(exclusions) = compile_exclusions(rule, skipped) else {
                continue;
            };
            let enabled = enabled_candidates(rule, strategies, skipped);
            if enabled.is_empty() {
                skipped.push(format!(
                    "{}: wildcard allow rule has no enabled strategy candidate; the affected subdomains stay direct",
                    rule.pattern
                ));
                continue;
            }
            index.insert_suffix(apex.clone(), enabled.clone(), exclusions);
            if let Some(group) = rule.group.as_deref().and_then(zone_group_domain) {
                index.insert_suffix_group(apex.clone(), group, enabled);
            }
            if rule.no_direct {
                index.mark_no_direct_suffix(apex.clone());
            }
            if let Some(action) = rule.quic_action {
                index.set_quic_action_suffix(apex, map_quic_action(action));
            }
        } else if rule.pattern.contains('/') {
            if !rule.exclusions.is_empty() {
                skipped.push(format!(
                    "{}: an IPv4 CIDR rule cannot list domain exclusions; the affected addresses stay direct",
                    rule.pattern
                ));
                continue;
            }
            let Ok(cidr) = Ipv4Cidr::parse(&rule.pattern) else {
                skipped.push(format!(
                    "{}: IPv4 CIDR pattern is not canonical; the affected addresses stay direct",
                    rule.pattern
                ));
                continue;
            };
            let enabled = enabled_candidates(rule, strategies, skipped);
            if enabled.is_empty() {
                skipped.push(format!(
                    "{}: IPv4 allow rule has no enabled strategy candidate; the affected addresses stay direct",
                    rule.pattern
                ));
                continue;
            }
            index.insert_ipv4(cidr, enabled);
        } else if rule.group.is_some() || rule.no_direct || rule.quic_action.is_some() {
            let Some(domain) = exact_domain(&rule.pattern) else {
                continue;
            };
            if !rule.matches(&domain) {
                continue;
            }
            let mut unused = Vec::new();
            let enabled = enabled_candidates(rule, strategies, &mut unused);
            if enabled.is_empty() {
                continue;
            }
            if let Some(group) = rule.group.as_deref().and_then(zone_group_domain) {
                index.insert_exact_group(domain.clone(), group, enabled);
            }
            if rule.no_direct {
                index.mark_no_direct_exact(domain.clone());
            }
            if let Some(action) = rule.quic_action {
                index.set_quic_action_exact(domain, map_quic_action(action));
            }
        }
    }

    for rule in rules
        .iter()
        .filter(|rule| rule.action == RuleAction::Exclude)
    {
        if !rule.exclusions.is_empty() {
            skipped.push(format!(
                "{}: exclude rules cannot list exclusions; the pattern is not represented and stays direct",
                rule.pattern
            ));
            continue;
        }
        if let Some(suffix) = wildcard_suffix(&rule.pattern) {
            match DomainName::parse(suffix) {
                Ok(apex) => index.exclude_subdomains(apex),
                Err(_) => skipped.push(format!(
                    "{}: wildcard exclusion is not a valid domain; it is not represented",
                    rule.pattern
                )),
            }
        } else if rule.pattern.contains('/') {
            match Ipv4Cidr::parse(&rule.pattern) {
                Ok(cidr) => index.exclude_ipv4(cidr),
                Err(_) => skipped.push(format!(
                    "{}: IPv4 exclusion is not canonical; it is not represented",
                    rule.pattern
                )),
            }
        } else {
            match DomainName::parse(&rule.pattern) {
                Ok(domain) => index.exclude_exact(domain),
                Err(_) => skipped.push(format!(
                    "{}: exclusion pattern is not a valid domain; it is not represented",
                    rule.pattern
                )),
            }
        }
    }
    index
}

/// Builds the UDP/QUIC and voice pipeline settings from the service sections.
///
/// Any inconsistency leaves the affected branch direct instead of failing
/// startup: capture must be enabled deliberately, the filter switches must
/// agree with the enabled sections, the QUIC fake host must parse, and
/// TTL/repeats must fit the profile ranges. Validation rejects the same cases
/// earlier with a precise diagnostic; this builder is the runtime fail-closed
/// backstop for a bundle assembled without validation.
fn map_quic_action(mode: QuicMode) -> QuicAction {
    match mode {
        QuicMode::Fake => QuicAction::Fake,
        QuicMode::Drop => QuicAction::Drop,
        QuicMode::IcmpUnreachable => QuicAction::IcmpUnreachable,
    }
}

pub(super) fn build_quic_policy(
    service: &ServiceConfig,
    candidates: &BTreeMap<DomainName, Vec<StrategyId>>,
    rule_index: &RuleIndex,
) -> Option<QuicPipelineConfig> {
    let quic_active = quic_capture_enabled(service);
    let quic_action = map_quic_action(service.quic.mode);
    let quic_fake = if quic_active && quic_action == QuicAction::Fake {
        service.quic.fake.as_ref().and_then(|config| {
            let host = DomainName::parse(&config.fake_host).ok()?;
            let ttl = u8::try_from(config.ttl).ok()?;
            let repeats = u8::try_from(config.repeats).ok()?;
            QuicFakeProfile::new(host, ttl, repeats).ok()
        })
    } else {
        None
    };
    let voice = if voice_capture_enabled(service) {
        service.voice.fake.as_ref().and_then(|config| {
            let ttl = u8::try_from(config.ttl).ok()?;
            let repeats = u8::try_from(config.repeats).ok()?;
            let mode = match config.mode {
                adpi_config::VoiceFakeMode::QuicInitial => {
                    adpi_strategies::VoiceFakeMode::QuicInitial
                }
                adpi_config::VoiceFakeMode::PreJunk => adpi_strategies::VoiceFakeMode::PreJunk,
            };
            let delay_ms = u16::try_from(config.delay_ms).ok()?;
            VoiceFakeProfile::with_mode(ttl, repeats, mode, delay_ms).ok()
        })
    } else {
        None
    };
    let has_quic_action = quic_active && (quic_action != QuicAction::Fake || quic_fake.is_some());
    if !has_quic_action && voice.is_none() {
        return None;
    }
    Some(QuicPipelineConfig {
        action: if has_quic_action {
            quic_action
        } else {
            QuicAction::Fake
        },
        fake: quic_fake,
        allowlist: RuleCandidates::new(candidates.clone(), rule_index.clone()),
        // Copied as configured: the packet layer validates the position again
        // and keeps the whole datagram when it cannot split, so an unvalidated
        // bundle cannot distort traffic here.
        fragment_bytes: if service.quic.enabled && quic_action == QuicAction::Fake {
            service.quic.fragment_bytes
        } else {
            0
        },
        voice,
        udplen_increment: if voice_capture_enabled(service) {
            service.voice.udplen_increment
        } else {
            None
        },
    })
}

/// Collects the enabled, deduplicated strategy candidates of one allow rule.
///
/// A candidate that this build did not construct is recorded in skipped_rules;
/// silently dropping it would hide that the rule selects fewer strategies.
pub(super) fn enabled_candidates(
    rule: &DomainRule,
    strategies: &[Strategy],
    skipped: &mut Vec<String>,
) -> Vec<StrategyId> {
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
    enabled
}

/// Compiles one rule's domain exclusions.
///
/// Returns None when an exclusion cannot be parsed; the whole rule is then left
/// out so an unknown exclusion cannot silently widen transformation.
pub(super) fn compile_exclusions(
    rule: &DomainRule,
    skipped: &mut Vec<String>,
) -> Option<Vec<DomainExclusion>> {
    let mut compiled = Vec::with_capacity(rule.exclusions.len());
    for exclusion in &rule.exclusions {
        if let Some(suffix) = wildcard_suffix(exclusion) {
            match DomainName::parse(suffix) {
                Ok(apex) => compiled.push(DomainExclusion::Subdomains(apex)),
                Err(_) => {
                    skipped.push(format!(
                        "{}: exclusion {} is not a valid wildcard suffix; the rule stays direct",
                        rule.pattern, exclusion
                    ));
                    return None;
                }
            }
        } else {
            match DomainName::parse(exclusion) {
                Ok(domain) => compiled.push(DomainExclusion::Exact(domain)),
                Err(_) => {
                    skipped.push(format!(
                        "{}: exclusion {} is not a valid domain; the rule stays direct",
                        rule.pattern, exclusion
                    ));
                    return None;
                }
            }
        }
    }
    Some(compiled)
}

/// Returns the suffix apex of a leading-wildcard pattern.
pub(super) fn wildcard_suffix(pattern: &str) -> Option<&str> {
    pattern.strip_prefix("*.")
}

pub(super) fn exact_domain(pattern: &str) -> Option<DomainName> {
    DomainName::parse(pattern).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use adpi_strategies::AutoTtl;

    const MIN_SERVICE: &str = r#"version = 1
[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = false
quic = false
ports = [443]
[queue]
capacity = 1024
batch_size = 32
max_wait_micros = 2000
[limits]
start_mode = "demand"
auto_switch = false
max_switches_per_domain_per_hour = 6
max_probes_per_domain_per_hour = 12
min_dwell_seconds = 60
handshake_budget_micros = 5000
max_data_packets = 0
[limits.updates]
mode = "automatic"
source = "github_releases"
[breaker]
failures = 3
window_seconds = 60
cooldown_seconds = 60
"#;

    const MIN_DOMAINS: &str = "version = 1\n";

    fn parse_strategy(strategies_toml: &str) -> StrategyConfig {
        ConfigBundle::from_toml_strs(MIN_SERVICE, MIN_DOMAINS, strategies_toml)
            .expect("test strategy config parses")
            .strategies
            .into_iter()
            .next()
            .expect("one strategy")
    }

    fn flat_fake(extra: &str) -> StrategyConfig {
        parse_strategy(&format!(
            "version = 1\n[[strategies]]\nid = \"tls_fake_sni\"\nenabled = true\nrisk = \"medium\"\ncost = 20\n[strategies.parameters]\nfake_host = \"cover.example\"\nttl = 3\n{extra}"
        ))
    }

    fn step_fake(extra: &str) -> StrategyConfig {
        parse_strategy(&format!(
            "version = 1\n[[strategies]]\nid = \"comp\"\nenabled = true\nrisk = \"medium\"\ncost = 20\n[[strategies.steps]]\nkind = \"fake\"\nfake_host = \"cover.example\"\nttl = 3\n{extra}"
        ))
    }

    fn extract_auto_ttl(strategy: &Strategy) -> Option<AutoTtl> {
        match &strategy.profile {
            StrategyProfile::FakeTls(profile) => profile.auto_ttl(),
            StrategyProfile::Composite(profile) => profile.fake().and_then(|f| f.auto_ttl()),
            other => panic!("unexpected profile {other:?}"),
        }
    }

    #[test]
    fn auto_ttl_defaults_and_bounds_apply_to_flat_and_step_fake_profiles() {
        for (extra, expected) in [
            ("", None),
            (
                "auto_ttl_delta = 2\n",
                Some(AutoTtl {
                    delta: 2,
                    min: 2,
                    max: 16,
                }),
            ),
            (
                "auto_ttl_delta = 3\nauto_ttl_min = 16\n",
                Some(AutoTtl {
                    delta: 3,
                    min: 16,
                    max: 16,
                }),
            ),
            (
                "auto_ttl_delta = 4\nauto_ttl_min = 1\nauto_ttl_max = 1\n",
                Some(AutoTtl {
                    delta: 4,
                    min: 1,
                    max: 1,
                }),
            ),
            (
                "auto_ttl_delta = 16\nauto_ttl_max = 32\n",
                Some(AutoTtl {
                    delta: 16,
                    min: 2,
                    max: 32,
                }),
            ),
        ] {
            let flat = build_strategy(&flat_fake(extra)).expect("flat strategy builds");
            assert_eq!(extract_auto_ttl(&flat), expected);
            let step = build_strategy(&step_fake(extra)).expect("step strategy builds");
            assert_eq!(extract_auto_ttl(&step), expected);
        }
    }

    #[test]
    fn auto_ttl_invalid_combinations_and_bounds_fail_with_policy_error() {
        for invalid in [
            "auto_ttl_min = 2\n",
            "auto_ttl_max = 16\n",
            "auto_ttl_delta = 2\nauto_ttl_min = 10\nauto_ttl_max = 5\n",
            "auto_ttl_delta = 2\nauto_ttl_max = 1\n",
            "auto_ttl_delta = 2\nauto_ttl_min = 17\n",
            "auto_ttl_delta = 0\n",
            "auto_ttl_delta = 17\n",
            "auto_ttl_delta = 2\nauto_ttl_max = 33\n",
        ] {
            assert!(
                matches!(
                    build_strategy(&flat_fake(invalid)),
                    Err(DataPathError::Policy(_))
                ),
                "flat fake must reject {invalid:?}"
            );
            assert!(
                matches!(
                    build_strategy(&step_fake(invalid)),
                    Err(DataPathError::Policy(_))
                ),
                "step fake must reject {invalid:?}"
            );
        }
    }

    #[test]
    fn phase2_opt_in_profiles_build_and_syndata_fails_closed_without_high_risk() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config");
        let mut bundle = ConfigBundle::load(&dir).expect("load shipped config");
        for id in [
            "tls_hostfakesplit",
            "tls_fake_ts_md5",
            "tls_seqovl_681",
            "tls_syndata",
        ] {
            let cfg = bundle
                .strategies
                .iter_mut()
                .find(|s| s.id.as_str() == id)
                .unwrap_or_else(|| panic!("missing {id}"));
            cfg.enabled = true;
            let built = build_strategy(cfg).unwrap_or_else(|e| panic!("{id} failed: {e}"));
            assert_eq!(built.id.as_str(), id);
        }

        // Fail-closed: syndata with risk != High must fail policy construction.
        let mut bad_syn = bundle
            .strategies
            .iter()
            .find(|s| s.id.as_str() == "tls_syndata")
            .expect("tls_syndata")
            .clone();
        bad_syn.risk = adpi_config::RiskLevel::Medium;
        assert!(matches!(
            build_strategy(&bad_syn),
            Err(DataPathError::Policy(_))
        ));

        // build_quic_policy forwards pre_junk mode and delay_ms.
        bundle.service.filter.udp = true;
        bundle.service.voice.enabled = true;
        bundle.service.voice.fake = Some(adpi_config::VoiceFakeConfig {
            ttl: 3,
            repeats: 2,
            mode: adpi_config::VoiceFakeMode::PreJunk,
            delay_ms: 5,
        });
        let quic = build_quic_policy(&bundle.service, &BTreeMap::new(), &RuleIndex::default())
            .expect("voice policy");
        let voice = quic.voice.expect("voice profile");
        assert_eq!(voice.mode(), adpi_strategies::VoiceFakeMode::PreJunk);
        assert_eq!(voice.delay_ms(), 5);
        assert_eq!(voice.ttl(), 3);
        assert_eq!(voice.repeats(), 2);
    }

    #[test]
    fn build_rule_index_forwards_group_and_no_direct_and_udp_silence_icmp() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config");
        let mut bundle = ConfigBundle::load(&dir).expect("load shipped config");
        let enabled_id = bundle
            .strategies
            .iter()
            .find(|s| s.enabled)
            .expect("enabled strategy")
            .id
            .clone();
        assert!(!bundle.service.quic.udp_silence_icmp);
        let default_policy = build_runtime_policy(&bundle).expect("default policy");
        assert!(default_policy.pipeline.udp_silence.is_none());

        bundle.service.quic.udp_silence_icmp = true;
        bundle.domains = vec![
            DomainRule {
                pattern: "*.discord.media".to_owned(),
                action: RuleAction::Allow,
                strategy_candidates: vec![enabled_id.clone()],
                exclusions: vec!["excluded.discord.media".to_owned()],
                group: Some("discord.media".to_owned()),
                no_direct: true,
                quic_action: None,
            },
            DomainRule {
                pattern: "api.example.com".to_owned(),
                action: RuleAction::Allow,
                strategy_candidates: vec![enabled_id],
                exclusions: Vec::new(),
                group: Some("example-zone".to_owned()),
                no_direct: true,
                quic_action: None,
            },
        ];

        let policy = build_runtime_policy(&bundle).expect("policy with group/no_direct");
        assert_eq!(
            policy.pipeline.udp_silence,
            Some(UdpSilenceConfig::default())
        );

        let table = RuleCandidates::new(policy.candidates, policy.rule_index);
        let voice = DomainName::parse("rtc.discord.media").expect("domain");
        let group_key = zone_group_domain("discord.media").expect("group");
        assert_eq!(table.group_for(&voice), Some(&group_key));
        assert!(table.is_no_direct(&voice));
        assert!(table.is_rule_key_no_direct(&adpi_core::rules::RuleKey::Domain(group_key)));

        let api = DomainName::parse("api.example.com").expect("domain");
        let api_group = zone_group_domain("example-zone").expect("group");
        assert_eq!(table.group_for(&api), Some(&api_group));
        assert!(table.is_no_direct(&api));

        let excluded = DomainName::parse("excluded.discord.media").expect("domain");
        assert!(table.candidates_for(&excluded).is_none());
        assert!(table.group_for(&excluded).is_none());
        assert!(!table.is_no_direct(&excluded));
    }
}
