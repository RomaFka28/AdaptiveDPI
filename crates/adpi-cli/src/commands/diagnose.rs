//! Read-only DPI detector (`adpi diagnose <domain>`).
//!
//! Runs bounded, local-only probes (system DNS vs DoH, TCP connect on 443, and
//! TLS/SNI HTTPS headers probe) and classifies the most likely interference
//! layer without modifying system state or touching the packet pipeline.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use adpi_win::doh;
use serde_json::json;

use super::{dns_verdict, system_is_sinkhole, ExitCode, RunResult};

const DOH_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_TIMEOUT: Duration = Duration::from_secs(3);
const TLS_TIMEOUT: Duration = Duration::from_secs(5);
const HTTPS_PORT: u16 = 443;

/// Outcome of the TCP port-443 reachability check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TcpProbeStatus {
    /// Connected cleanly to `<target>:443`.
    Ok,
    /// Connection attempt timed out.
    Timeout,
    /// Peer actively refused the connection.
    Refused,
    /// Connection was reset during handshake.
    Reset,
    /// Route/network/other I/O error.
    Unreachable,
    /// Skipped because no IPv4 address was available.
    Skipped,
}

impl TcpProbeStatus {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Timeout => "timeout",
            Self::Refused => "refused",
            Self::Reset => "reset",
            Self::Unreachable => "unreachable",
            Self::Skipped => "skipped",
        }
    }
}

/// Outcome of the TLS/SNI HTTPS headers probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TlsProbeStatus {
    /// TLS handshake + HTTP headers succeeded.
    Ok,
    /// Handshake or header exchange failed (timeout, reset, or cert mismatch).
    BlockedOrFailed,
    /// Skipped because DNS returned NXDOMAIN or TCP could not connect.
    Skipped,
}

impl TlsProbeStatus {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::BlockedOrFailed => "blocked_or_failed",
            Self::Skipped => "skipped",
        }
    }
}

/// Classified DPI diagnosis verdict and actionable hint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DiagnosisVerdict {
    /// Short machine-readable verdict code.
    pub(crate) code: &'static str,
    /// Concise human-readable recommendation.
    pub(crate) hint: &'static str,
}

/// Pure verdict classifier from DNS, TCP, and TLS probe outcomes.
#[must_use]
pub(crate) fn classify_diagnosis(
    dns_status: &str,
    tcp_status: &TcpProbeStatus,
    tls_status: &TlsProbeStatus,
) -> DiagnosisVerdict {
    if dns_status == "doh_nxdomain" {
        return DiagnosisVerdict {
            code: "nxdomain",
            hint: "domain does not exist according to DoH",
        };
    }
    if dns_status == "dns_blocked" {
        return DiagnosisVerdict {
            code: "dns_blocked",
            hint: "system DNS failed or returned a sinkhole while DoH resolved; enable [dns_pin] or DoH",
        };
    }
    match tcp_status {
        TcpProbeStatus::Timeout
        | TcpProbeStatus::Refused
        | TcpProbeStatus::Reset
        | TcpProbeStatus::Unreachable => {
            return DiagnosisVerdict {
                code: "ip_blocked",
                hint: "TCP port 443 is unreachable; likely an IP/routing block (DPI splitting alone cannot bypass IP blocks)",
            };
        }
        TcpProbeStatus::Skipped => {
            return DiagnosisVerdict {
                code: "inconclusive",
                hint: "no IPv4 address could be resolved to test TCP/TLS reachability",
            };
        }
        TcpProbeStatus::Ok => {}
    }

    match tls_status {
        TlsProbeStatus::Ok => DiagnosisVerdict {
            code: "ok",
            hint: "no DPI block detected on DNS, TCP/443, or TLS/SNI",
        },
        TlsProbeStatus::BlockedOrFailed => DiagnosisVerdict {
            code: "sni_blocked",
            hint: "TCP/443 connects but TLS/SNI fails; classic DPI SNI block — add domain to domains.toml",
        },
        TlsProbeStatus::Skipped => DiagnosisVerdict {
            code: "inconclusive",
            hint: "TLS probe was skipped",
        },
    }
}

/// Classifies a `TcpStream::connect_timeout` error into a coarse status.
fn classify_tcp_error(kind: ErrorKind) -> TcpProbeStatus {
    match kind {
        ErrorKind::TimedOut => TcpProbeStatus::Timeout,
        ErrorKind::ConnectionRefused => TcpProbeStatus::Refused,
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => TcpProbeStatus::Reset,
        _ => TcpProbeStatus::Unreachable,
    }
}

/// Runs the read-only DPI diagnostic pipeline for `domain`.
pub(crate) fn run(domain: &str, json_output: bool) -> RunResult {
    // Stage 1: System DNS vs DoH.
    let system_raw = (domain, 0u16)
        .to_socket_addrs()
        .map(|addresses| {
            let mut values: Vec<String> =
                addresses.map(|address| address.ip().to_string()).collect();
            values.sort();
            values.dedup();
            values
        })
        .map_err(|error| error.to_string());
    let system_had_ipv6 = system_raw.as_ref().ok().is_some_and(|values| {
        values
            .iter()
            .any(|value| value.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()))
    });
    let system_ipv4 = system_raw.map(|values| {
        values
            .into_iter()
            .filter(|value| value.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4()))
            .collect::<Vec<_>>()
    });
    let ipv6_only = system_had_ipv6 && system_ipv4.as_ref().is_ok_and(Vec::is_empty);
    let system_sinkhole = system_ipv4
        .as_ref()
        .is_ok_and(|values| system_is_sinkhole(values));
    let doh_answer = doh::query_a(domain, DOH_TIMEOUT);

    let system_addresses = system_ipv4.clone().unwrap_or_default();
    let mut doh_addresses: Vec<String> = doh_answer
        .as_ref()
        .map(|answer| answer.addresses.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    doh_addresses.sort();
    doh_addresses.dedup();

    let verdict_system = if system_sinkhole {
        Ok(Vec::new())
    } else {
        system_ipv4.clone()
    };
    let dns_status = dns_verdict(&verdict_system, ipv6_only, &doh_answer);

    // Pick a target IPv4 for TCP/443 check: prefer a non-sinkhole system IP,
    // falling back to DoH so we can still test IP reachability.
    let target_ip: Option<Ipv4Addr> = if !system_sinkhole {
        system_addresses
            .iter()
            .find_map(|addr| addr.parse::<Ipv4Addr>().ok())
    } else {
        None
    }
    .or_else(|| {
        doh_answer
            .as_ref()
            .ok()
            .and_then(|answer| answer.addresses.first().copied())
    });

    // Stage 2: TCP connect to <target_ip>:443.
    let (tcp_status, tcp_latency_ms, tcp_error) = if dns_status == "doh_nxdomain" {
        (TcpProbeStatus::Skipped, None, None)
    } else if let Some(ip) = target_ip {
        let addr = SocketAddr::from((ip, HTTPS_PORT));
        let started = Instant::now();
        match TcpStream::connect_timeout(&addr, TCP_TIMEOUT) {
            Ok(_stream) => (
                TcpProbeStatus::Ok,
                Some(started.elapsed().as_millis() as u64),
                None,
            ),
            Err(error) => (
                classify_tcp_error(error.kind()),
                Some(started.elapsed().as_millis() as u64),
                Some(error.to_string()),
            ),
        }
    } else {
        (TcpProbeStatus::Skipped, None, None)
    };

    // Stage 3: TLS/SNI HTTPS probe (only when DNS is not NXDOMAIN and TCP succeeded).
    let (tls_status, tls_latency_ms) = if dns_status != "doh_nxdomain"
        && dns_status != "dns_blocked"
        && tcp_status == TcpProbeStatus::Ok
    {
        let started = Instant::now();
        let ok = doh::probe_tls(domain, TLS_TIMEOUT);
        let elapsed = started.elapsed().as_millis() as u64;
        (
            if ok {
                TlsProbeStatus::Ok
            } else {
                TlsProbeStatus::BlockedOrFailed
            },
            Some(elapsed),
        )
    } else {
        (TlsProbeStatus::Skipped, None)
    };

    // Stage 4: Classify overall verdict and render.
    let verdict = classify_diagnosis(dns_status, &tcp_status, &tls_status);
    let system_error = system_ipv4.err();
    let doh_error = doh_answer.as_ref().err().map(ToString::to_string);

    let output = render_output(
        domain,
        dns_status,
        &system_addresses,
        system_error.as_deref(),
        system_sinkhole,
        &doh_addresses,
        doh_error.as_deref(),
        target_ip,
        &tcp_status,
        tcp_latency_ms,
        tcp_error.as_deref(),
        &tls_status,
        tls_latency_ms,
        &verdict,
        json_output,
    );
    RunResult::ok(ExitCode::Ok, output)
}

#[allow(clippy::too_many_arguments)]
fn render_output(
    domain: &str,
    dns_status: &str,
    system_addresses: &[String],
    system_error: Option<&str>,
    system_sinkhole: bool,
    doh_addresses: &[String],
    doh_error: Option<&str>,
    target_ip: Option<Ipv4Addr>,
    tcp_status: &TcpProbeStatus,
    tcp_latency_ms: Option<u64>,
    tcp_error: Option<&str>,
    tls_status: &TlsProbeStatus,
    tls_latency_ms: Option<u64>,
    verdict: &DiagnosisVerdict,
    json_output: bool,
) -> String {
    if json_output {
        return json!({
            "domain": domain,
            "dns": {
                "verdict": dns_status,
                "system_addresses": system_addresses,
                "system_error": system_error,
                "system_sinkhole": system_sinkhole,
                "doh_addresses": doh_addresses,
                "doh_error": doh_error,
            },
            "tcp": {
                "status": tcp_status.as_str(),
                "target": target_ip.map(|ip| format!("{ip}:{HTTPS_PORT}")),
                "latency_ms": tcp_latency_ms,
                "error": tcp_error,
            },
            "tls": {
                "status": tls_status.as_str(),
                "latency_ms": tls_latency_ms,
            },
            "verdict": verdict.code,
            "hint": verdict.hint,
        })
        .to_string();
    }

    let sys_text = system_error
        .map(|err| format!("error: {err}"))
        .unwrap_or_else(|| {
            if system_addresses.is_empty() {
                "none".to_owned()
            } else {
                system_addresses.join(", ")
            }
        });
    let doh_text = doh_error
        .map(|err| format!("error: {err}"))
        .unwrap_or_else(|| {
            if doh_addresses.is_empty() {
                "none".to_owned()
            } else {
                doh_addresses.join(", ")
            }
        });
    let tcp_detail = match (target_ip, tcp_latency_ms, tcp_error) {
        (Some(ip), Some(ms), None) => format!(" ({ip}:{HTTPS_PORT}, {ms} ms)"),
        (Some(ip), Some(ms), Some(err)) => format!(" ({ip}:{HTTPS_PORT}, {ms} ms, {err})"),
        _ => String::new(),
    };
    let tls_detail = tls_latency_ms
        .map(|ms| format!(" ({ms} ms)"))
        .unwrap_or_default();

    format!(
        "domain: {domain}\ndns: {dns_status} (system: {sys_text}; doh: {doh_text})\ntcp: {}{tcp_detail}\ntls: {}{tls_detail}\nverdict: {}\nhint: {}\n",
        tcp_status.as_str(),
        tls_status.as_str(),
        verdict.code,
        verdict.hint,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_healthy_domain_as_ok() {
        let verdict = classify_diagnosis("match", &TcpProbeStatus::Ok, &TlsProbeStatus::Ok);
        assert_eq!(verdict.code, "ok");

        let cdn = classify_diagnosis("mismatch", &TcpProbeStatus::Ok, &TlsProbeStatus::Ok);
        assert_eq!(cdn.code, "ok");
    }

    #[test]
    fn classifies_dns_nxdomain_and_dns_blocked() {
        let nx = classify_diagnosis(
            "doh_nxdomain",
            &TcpProbeStatus::Skipped,
            &TlsProbeStatus::Skipped,
        );
        assert_eq!(nx.code, "nxdomain");

        let dns_blk =
            classify_diagnosis("dns_blocked", &TcpProbeStatus::Ok, &TlsProbeStatus::Skipped);
        assert_eq!(dns_blk.code, "dns_blocked");
    }

    #[test]
    fn classifies_ip_block_when_tcp_fails() {
        for status in [
            TcpProbeStatus::Timeout,
            TcpProbeStatus::Refused,
            TcpProbeStatus::Reset,
            TcpProbeStatus::Unreachable,
        ] {
            let verdict = classify_diagnosis("match", &status, &TlsProbeStatus::Skipped);
            assert_eq!(verdict.code, "ip_blocked");
        }
    }

    #[test]
    fn classifies_sni_block_when_tcp_connects_but_tls_fails() {
        let verdict = classify_diagnosis(
            "match",
            &TcpProbeStatus::Ok,
            &TlsProbeStatus::BlockedOrFailed,
        );
        assert_eq!(verdict.code, "sni_blocked");
    }

    #[test]
    fn renders_both_text_and_valid_json() {
        let verdict = classify_diagnosis(
            "match",
            &TcpProbeStatus::Ok,
            &TlsProbeStatus::BlockedOrFailed,
        );
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        let text = render_output(
            "example.com",
            "match",
            &["93.184.216.34".to_owned()],
            None,
            false,
            &["93.184.216.34".to_owned()],
            None,
            Some(ip),
            &TcpProbeStatus::Ok,
            Some(25),
            None,
            &TlsProbeStatus::BlockedOrFailed,
            Some(400),
            &verdict,
            false,
        );
        assert!(text.contains("domain: example.com"));
        assert!(text.contains("tcp: ok (93.184.216.34:443, 25 ms)"));
        assert!(text.contains("tls: blocked_or_failed (400 ms)"));
        assert!(text.contains("verdict: sni_blocked"));

        let json_text = render_output(
            "example.com",
            "match",
            &["93.184.216.34".to_owned()],
            None,
            false,
            &["93.184.216.34".to_owned()],
            None,
            Some(ip),
            &TcpProbeStatus::Ok,
            Some(25),
            None,
            &TlsProbeStatus::BlockedOrFailed,
            Some(400),
            &verdict,
            true,
        );
        let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid json");
        assert_eq!(parsed["domain"], "example.com");
        assert_eq!(parsed["verdict"], "sni_blocked");
        assert_eq!(parsed["tcp"]["status"], "ok");
        assert_eq!(parsed["tls"]["status"], "blocked_or_failed");
    }

    #[test]
    fn parses_diagnose_command_and_rejects_ip_or_wildcard() {
        let cli = crate::parse(["adpi", "diagnose", "Example.COM", "--json"]).expect("parses");
        assert!(cli.json);
        assert_eq!(
            cli.command,
            crate::CliCommand::Diagnose("example.com".to_owned())
        );

        assert!(crate::parse(["adpi", "diagnose", "1.1.1.1"]).is_err());
        assert!(crate::parse(["adpi", "diagnose", "*.example.com"]).is_err());
        assert!(crate::parse(["adpi", "diagnose"]).is_err());
    }
}
