//! Local and pre-release throughput benchmarks for `adpi-win`.
//!
//! Runs with `harness = false` using only `std::time::Instant` and
//! `std::hint::black_box` (no extra benchmark dependencies).
//! Set `ADPI_BENCH_QUICK=1` for fast smoke sizes.
//!
//! Note: `PolicySnapshot`, `RuntimePolicy`, and `RuntimeStatus` do not derive
//! `Serialize`, so status/diagnostics JSON serialization is benchmarked via
//! `MetricsSnapshot` and `DoctorReport` (matching `docs/roadmap-v1.3.md` `B14`).

#[cfg(windows)]
mod bench {
    use std::hint::black_box;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use adpi_model::DomainName;
    use adpi_win::doctor::{
        ConfigCheck, ConflictReport, DoctorReport, DriverCheck, FailOpenCheck, ServiceCheck,
    };
    use adpi_win::metrics::LocalMetrics;
    use adpi_win::{DnsCache, Metrics, DEFAULT_CAPACITY, DEFAULT_TTL_MS};

    fn is_quick_mode() -> bool {
        std::env::var("ADPI_BENCH_QUICK").is_ok_and(|value| {
            let trimmed = value.trim();
            !trimmed.is_empty() && trimmed != "0"
        })
    }

    fn print_summary(label: &str, iters: usize, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        let ms = secs * 1_000.0;
        let ops = if secs > 0.0 {
            (iters as f64) / secs
        } else {
            0.0
        };
        println!("{label:<32} iters={iters:>7} elapsed_ms={ms:>9.3} ops_per_sec={ops:>12.0}");
    }

    fn make_ip(index: usize) -> IpAddr {
        let a = ((index >> 8) & 0xff) as u8;
        let b = (index & 0xff) as u8;
        IpAddr::V4(Ipv4Addr::new(198, 51, a, b))
    }

    fn bench_dns_cache(iters: usize) {
        let capacity = DEFAULT_CAPACITY.max(1);
        let domains: Vec<DomainName> = (0..16)
            .map(|i| DomainName::parse(&format!("host-{i}.example.com")).expect("valid domain"))
            .collect();
        let ips: Vec<IpAddr> = (0..iters.min(capacity)).map(make_ip).collect();
        let mut cache = DnsCache::with_capacity(DEFAULT_TTL_MS, capacity);

        let start = Instant::now();
        for i in 0..iters {
            let ip = ips[i % ips.len()];
            let domain = domains[i % domains.len()].clone();
            cache.insert(ip, domain, 1_000);
        }
        let insert_elapsed = start.elapsed();
        black_box(cache.len());
        print_summary("dns_cache_insert", iters, insert_elapsed);

        let mut hits = 0usize;
        let start = Instant::now();
        for i in 0..iters {
            let ip = ips[i % ips.len()];
            if cache.lookup(ip, 1_000).is_some() {
                hits += 1;
            }
        }
        let lookup_elapsed = start.elapsed();
        black_box(hits);
        print_summary("dns_cache_lookup", iters, lookup_elapsed);
    }

    fn bench_metrics_json(iters: usize) {
        let metrics = LocalMetrics::new();
        for i in 0..64u64 {
            metrics.increment(adpi_win::SUCCESS_METRIC, 1);
            metrics.observe(adpi_win::LATENCY_METRIC, Duration::from_micros(100 + i * 5));
        }
        metrics.increment(adpi_win::FAILURE_METRIC, 3);
        metrics.increment(adpi_win::FAIL_OPEN_METRIC, 1);
        metrics.increment(adpi_win::STRATEGY_SWITCH_METRIC, 2);
        let snapshot = metrics.snapshot();

        let mut total_bytes = 0usize;
        let start = Instant::now();
        for _ in 0..iters {
            let json = serde_json::to_string(&snapshot).expect("metrics snapshot serializes");
            total_bytes = total_bytes.wrapping_add(json.len());
            black_box(json);
        }
        let elapsed = start.elapsed();
        black_box(total_bytes);
        print_summary("metrics_snapshot_json", iters, elapsed);
    }

    fn bench_doctor_report_json(iters: usize) {
        let report = DoctorReport {
            service: ServiceCheck::Running,
            service_start_mode: None,
            driver: DriverCheck::Ready { major: 2, minor: 2 },
            config: ConfigCheck::Valid,
            conflicts: ConflictReport {
                checked: true,
                ..ConflictReport::default()
            },
            bfe: Some(ServiceCheck::Running),
            fail_open: FailOpenCheck::Ready {
                queue_capacity: 1_024,
            },
            selection: None,
            dns_fallback: Some("available".to_string()),
            environment: None,
            event_log: None,
            tcp_timestamps: None,
            primary_cause: None,
        };

        let mut total_bytes = 0usize;
        let start = Instant::now();
        for _ in 0..iters {
            let json = serde_json::to_string(&report).expect("doctor report serializes");
            total_bytes = total_bytes.wrapping_add(json.len());
            black_box(json);
        }
        let elapsed = start.elapsed();
        black_box(total_bytes);
        print_summary("doctor_report_json", iters, elapsed);
    }

    pub fn run() {
        let quick = is_quick_mode();
        let dns_iters = if quick { 5_000 } else { 100_000 };
        let json_iters = if quick { 2_000 } else { 50_000 };

        println!(
            "adpi-win win_bench (mode={})",
            if quick { "quick" } else { "full" }
        );
        bench_dns_cache(dns_iters);
        bench_metrics_json(json_iters);
        bench_doctor_report_json(json_iters);
    }
}

#[cfg(windows)]
fn main() {
    bench::run();
}

#[cfg(not(windows))]
fn main() {}
