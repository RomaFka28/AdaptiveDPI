use super::*;

fn hex(bytes: &[u8]) -> String {
    sha256(bytes).to_string()
}

fn temp_dir(tag: &str) -> PathBuf {
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "adpi-service-update-{tag}-{}-{sequence}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn staging_attempt(root: &Path, sequence: u64) -> PathBuf {
    let path = root.join(format!(
        "0.2.0-{}-{sequence}-{sequence}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn setup_release_metadata_round_trip_and_verification() {
    struct MapTransport {
        responses: BTreeMap<String, Vec<u8>>,
        calls: Vec<String>,
    }

    impl ReleaseTransport for MapTransport {
        fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, UpdateError> {
            self.calls.push(request.url.clone());
            match self.responses.get(&request.url) {
                Some(body) => Ok(HttpResponse {
                    status: 200,
                    body: body.clone(),
                }),
                None => Err(UpdateError::HttpStatus {
                    url: request.url.clone(),
                    status: 404,
                }),
            }
        }
    }

    struct ExpectedSigTrust(&'static str);
    impl AttestationTrust for ExpectedSigTrust {
        fn verify(
            &self,
            statement: &AttestationStatement,
            signature: &str,
        ) -> Result<(), UpdateError> {
            let canonical = String::from_utf8(statement.canonical_bytes()).unwrap();
            assert!(canonical.starts_with("adaptivedpi-attestation-v1\n"));
            assert!(canonical.contains("subject=AdaptiveDPI-Setup.exe\n"));
            if signature == self.0 {
                Ok(())
            } else {
                Err(UpdateError::AttestationSignatureRejected {
                    reason: "bad signature".to_owned(),
                })
            }
        }
    }

    let setup_bytes = b"MZ-fake-setup-installer-payload".to_vec();
    let setup_hash = hex(&setup_bytes);
    let setup_browser_url =
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v1.3.0/AdaptiveDPI-Setup.exe";
    let setup_api_url = "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/9002";
    let manifest_api_url =
        "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/9001";
    let manifest_json = format!(
        r#"{{
            "version": "1.3.0",
            "channel": "stable",
            "assets": [{{
                "name": "AdaptiveDPI-Setup.exe",
                "url": "{setup_browser_url}",
                "size": {}
            }}],
            "checksums": {{
                "AdaptiveDPI-Setup.exe": "{setup_hash}"
            }},
            "attestation": {{
                "predicate_type": "https://adaptivedpi.local/release/v1",
                "subjects": [{{
                    "name": "AdaptiveDPI-Setup.exe",
                    "sha256": "{setup_hash}"
                }}],
                "signature": "valid-sig"
            }}
        }}"#,
        setup_bytes.len()
    );
    let index_json = format!(
        r#"{{
            "tag_name": "v1.3.0",
            "draft": false,
            "prerelease": false,
            "assets": [
                {{
                    "name": "setup-release.json",
                    "url": "{manifest_api_url}",
                    "browser_download_url": "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v1.3.0/setup-release.json",
                    "size": {}
                }},
                {{
                    "name": "AdaptiveDPI-Setup.exe",
                    "url": "{setup_api_url}",
                    "browser_download_url": "{setup_browser_url}",
                    "size": {}
                }}
            ]
        }}"#,
        manifest_json.len(),
        setup_bytes.len()
    );

    // 1. Happy path
    let mut responses = BTreeMap::new();
    responses.insert(
        LATEST_STABLE_RELEASE_URL.to_owned(),
        index_json.into_bytes(),
    );
    responses.insert(manifest_api_url.to_owned(), manifest_json.into_bytes());
    responses.insert(setup_api_url.to_owned(), setup_bytes.clone());
    let mut client = ReleaseClient::new(MapTransport {
        responses: responses.clone(),
        calls: Vec::new(),
    });
    let metadata = client.latest_stable_setup().unwrap();
    assert_eq!(metadata.version, ReleaseVersion::parse("1.3.0").unwrap());
    assert_eq!(metadata.asset.url, setup_api_url);
    let dest = temp_dir("setup-ok");
    let path = client
        .download_verified_setup(&metadata, &ExpectedSigTrust("valid-sig"), &dest)
        .unwrap();
    assert_eq!(path, dest.join("AdaptiveDPI-Setup-v1.3.0.exe"));
    assert_eq!(fs::read(&path).unwrap(), setup_bytes);
    // 1b. Re-running with an already-verified file returns immediately without re-downloading.
    let mut reuse_responses = responses.clone();
    reuse_responses.remove(setup_api_url);
    let mut reuse_client = ReleaseClient::new(MapTransport {
        responses: reuse_responses,
        calls: Vec::new(),
    });
    let reused = reuse_client
        .download_verified_setup(&metadata, &ExpectedSigTrust("valid-sig"), &dest)
        .unwrap();
    assert_eq!(reused, path);
    assert!(reuse_client.transport.calls.is_empty());
    let _ = fs::remove_dir_all(&dest);

    // 2. Bad signature fails BEFORE downloading setup binary
    let mut bad_sig_client = ReleaseClient::new(MapTransport {
        responses: responses.clone(),
        calls: Vec::new(),
    });
    let bad_meta = bad_sig_client.latest_stable_setup().unwrap();
    let calls_before = bad_sig_client.transport.calls.len();
    let dest_bad = temp_dir("setup-badsig");
    let err = bad_sig_client
        .download_verified_setup(&bad_meta, &ExpectedSigTrust("other-sig"), &dest_bad)
        .unwrap_err();
    assert!(matches!(
        err,
        UpdateError::AttestationSignatureRejected { .. }
    ));
    assert_eq!(bad_sig_client.transport.calls.len(), calls_before);
    let _ = fs::remove_dir_all(&dest_bad);

    // 3. Bad SHA-256 fails and cleans up temp file
    let mut bad_hash_responses = responses.clone();
    bad_hash_responses.insert(
        setup_api_url.to_owned(),
        b"tampered-installer-payload-0000".to_vec(),
    );
    let mut bad_hash_client = ReleaseClient::new(MapTransport {
        responses: bad_hash_responses,
        calls: Vec::new(),
    });
    let bad_hash_meta = bad_hash_client.latest_stable_setup().unwrap();
    let dest_hash = temp_dir("setup-badhash");
    let err = bad_hash_client
        .download_verified_setup(&bad_hash_meta, &ExpectedSigTrust("valid-sig"), &dest_hash)
        .unwrap_err();
    assert!(matches!(err, UpdateError::ChecksumMismatch { .. }));
    assert!(!dest_hash.join("AdaptiveDPI-Setup-v1.3.0.exe").exists());
    let _ = fs::remove_dir_all(&dest_hash);

    // 4. Missing setup-release.json returns MissingAsset
    let missing_index = r#"{"tag_name":"v1.3.0","draft":false,"prerelease":false,"assets":[]}"#;
    let mut missing_responses = BTreeMap::new();
    missing_responses.insert(
        LATEST_STABLE_RELEASE_URL.to_owned(),
        missing_index.as_bytes().to_vec(),
    );
    let mut missing_client = ReleaseClient::new(MapTransport {
        responses: missing_responses,
        calls: Vec::new(),
    });
    let err = missing_client.latest_stable_setup().unwrap_err();
    assert!(matches!(err, UpdateError::MissingAsset(name) if name == SETUP_MANIFEST_ASSET));

    // 5. Draft / prerelease is rejected
    let draft_index = r#"{"tag_name":"v1.3.0","draft":true,"prerelease":false,"assets":[]}"#;
    let mut draft_responses = BTreeMap::new();
    draft_responses.insert(
        LATEST_STABLE_RELEASE_URL.to_owned(),
        draft_index.as_bytes().to_vec(),
    );
    let mut draft_client = ReleaseClient::new(MapTransport {
        responses: draft_responses,
        calls: Vec::new(),
    });
    let err = draft_client.latest_stable_setup().unwrap_err();
    assert!(matches!(err, UpdateError::NotStable { .. }));
}

#[test]
fn every_installable_asset_is_known_to_uninstall() {
    for name in adpi_config::UPDATE_PAYLOAD_FILES {
        assert!(classify_asset(name).is_ok(), "{name} must be installable");
    }
    for name in [
        "adpi-service.exe",
        "adpi-cli.exe",
        "service.toml",
        "domains.toml",
        "strategies.toml",
        "verify-windivert-package.ps1",
    ] {
        assert!(classify_asset(name).is_ok(), "{name} is an asset");
        assert!(
            adpi_config::UPDATE_PAYLOAD_FILES
                .iter()
                .any(|payload| payload.eq_ignore_ascii_case(name)),
            "{name} must be in the uninstall payload"
        );
    }
}

#[test]
fn a_stale_image_name_needs_numeric_pid_and_sequence() {
    assert!(is_stale_image_name(".adpi-cli.exe.4242.7.old"));
    for name in [
        ".adpi-cli.exe.x.7.old",
        ".adpi-cli.exe.4242.y.old",
        ".adpi-cli.exe.4242.old",
        "adpi-cli.exe.4242.7.old",
        ".foreign.exe.4242.7.old",
    ] {
        assert!(!is_stale_image_name(name), "{name} must stay foreign");
    }
}

#[test]
fn sha256_matches_fips_known_answers() {
    assert_eq!(
        hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        hex(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        hex(&million_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn digest_hex_round_trip() {
    let digest = sha256(b"abc");
    assert_eq!(Sha256Digest::parse_hex(&digest.to_hex()).unwrap(), digest);
    assert_eq!(digest.as_bytes().len(), 32);
    assert!(Sha256Digest::parse_hex("00").is_err());
}

#[test]
fn version_parsing_is_strict() {
    assert_eq!(
        ReleaseVersion::parse("v0.2.1").unwrap(),
        ReleaseVersion::new(0, 2, 1)
    );
    assert!(ReleaseVersion::parse("0.2").is_err());
    assert!(ReleaseVersion::parse("0.2.1.4").is_err());
    assert!(ReleaseVersion::parse("0.2.1-beta").is_err());
    assert!(ReleaseVersion::parse("zero.2.1").is_err());
}

#[test]
fn statement_covers_version_channel_and_digests() {
    let digest = sha256(b"exe");
    let statement = AttestationStatement {
        version: ReleaseVersion::new(0, 2, 0),
        channel: ReleaseChannel::Stable,
        subjects: vec![AttestationSubject {
            name: "adpi-service.exe".to_owned(),
            sha256: digest,
        }],
    };
    let text = String::from_utf8(statement.canonical_bytes()).unwrap();
    assert!(text.starts_with("adaptivedpi-attestation-v1\n"));
    assert!(text.contains("version=0.2.0\n"));
    assert!(text.contains("channel=stable\n"));
    assert!(text.contains(&format!("sha256={digest}\n")));
}

#[cfg(windows)]
#[test]
fn staging_prune_keeps_an_attempt_whose_lock_is_held() {
    let root = temp_dir("prune-locked");
    let locked = staging_attempt(&root, 1);
    for sequence in 2..=5 {
        staging_attempt(&root, sequence);
    }
    let lock = StagingAttemptLock::acquire(&locked).unwrap();

    // Everything is old enough to be abandoned, but a held lock wins.
    prune_staging_attempts(&root, 0, Duration::ZERO, SystemTime::now());
    assert!(locked.is_dir(), "a locked attempt must never be pruned");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);

    drop(lock);
    prune_staging_attempts(&root, 0, Duration::ZERO, SystemTime::now());
    assert!(!locked.exists(), "an unlocked abandoned attempt is pruned");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn staging_prune_keeps_recent_attempts_until_the_ttl() {
    let root = temp_dir("prune-ttl");
    for sequence in 1..=5 {
        staging_attempt(&root, sequence);
    }

    prune_staging_attempts(&root, 4, STAGING_ATTEMPT_TTL, SystemTime::now());
    assert_eq!(
        fs::read_dir(&root).unwrap().count(),
        5,
        "recent attempts are kept even beyond the limit"
    );

    prune_staging_attempts(&root, 4, Duration::ZERO, SystemTime::now());
    assert_eq!(
        fs::read_dir(&root).unwrap().count(),
        4,
        "attempts past the TTL are pruned"
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn update_lock_recovers_from_stale_file_and_blocks_concurrent_holder() {
    let root = temp_dir("os-update-lock");
    let lock_path = root.join(UPDATE_LOCK_FILE);
    fs::write(&lock_path, b"pid=99999\n").expect("stale lock file");

    let mut first = InstallRoot::new(&root);
    first
        .acquire_update_lock()
        .expect("stale lock file must recover automatically");
    let mut second = InstallRoot::new(&root);
    let busy = second
        .acquire_update_lock()
        .expect_err("held OS lock must block second updater");
    assert!(matches!(busy, UpdateError::UpdateBusy { .. }), "{busy:?}");

    drop(first);
    let mut third = InstallRoot::new(&root);
    third
        .acquire_update_lock()
        .expect("released lock must allow re-acquire");
    drop(third);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn release_priority_merge_carries_only_matching_first_candidate() {
    let domains = |text| toml::from_str::<DomainsFile>(text).unwrap();
    let existing = domains(
        "version = 1\n[[rules]]\npattern = \"EXAMPLE.COM.\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\", \"tls_other\"]\n[[rules]]\npattern = \"user.example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\"]\n",
    );
    let release = "version = 1\n[[rules]]\npattern = \"example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
    let strategies = "version = 1\n[[strategies]]\nid = \"tls_multidisorder\"\nenabled = true\nrisk = \"low\"\ncost = 20\n";
    let merged = merge_release_domain_priorities(&existing.rules, release, strategies)
        .unwrap()
        .unwrap();
    let merged = domains(&merged);
    assert_eq!(merged.rules.len(), 1);
    let candidates: Vec<_> = merged.rules[0]
        .strategy_candidates
        .iter()
        .map(|id| id.as_str())
        .collect();
    assert_eq!(candidates, ["tls_multidisorder", "tls_split"]);
}

#[test]
fn data_root_update_preserves_user_service_toml_syncs_active_and_rolls_back() {
    let root = temp_dir("data-root-install");
    let data = temp_dir("data-root-dir");
    let staged = temp_dir("data-root-staged");

    let user_service = "version = 1\n\n[filter]\nipv4 = true\nipv6 = false\ntcp = true\nudp = false\nquic = false\nnarrow_inbound = false\nports = [80, 443]\n";
    let old_domains =
        "version = 1\n\n[[rules]]\npattern = \"example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
    let old_strategies =
        "version = 1\n\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"low\"\ncost = 10\n\n[strategies.parameters]\nsplit_positions = [\"sni\"]\ndisorder = false\n";
    fs::write(data.join(SERVICE_FILE), user_service).unwrap();
    fs::write(data.join(DOMAINS_FILE), old_domains).unwrap();
    fs::write(data.join(STRATEGIES_FILE), old_strategies).unwrap();

    // Create an existing active.toml so reload_from_sources() must refresh it.
    let store = FileConfigStore::open(&data, Arc::new(SystemClock::new())).unwrap();
    let mut initial_bundle = store.current().as_ref().clone();
    initial_bundle.domains[0].pattern = "old-active.example.com".to_owned();
    store.apply(initial_bundle).unwrap();
    assert!(data.join(ACTIVE_FILE_NAME).is_file());

    let user_path = data.join(adpi_config::DOMAINS_USER_FILE);
    let user_domains = b"version = 1\n[[rules]]\npattern = \"NEW.EXAMPLE.COM.\"\naction = \"exclude\"\n[[rules]]\npattern = \"user.example.com\"\naction = \"exclude\"\n";
    fs::write(&user_path, user_domains).unwrap();

    let release_service = include_str!("../../../../config/service.toml").as_bytes();
    let new_domains =
        b"version = 1\n\n[[rules]]\npattern = \"new.example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\"]\n[[rules]]\npattern = \"other.example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\"]\n";
    let new_strategies = b"version = 1\n\n[[strategies]]\nid = \"tls_multidisorder\"\nenabled = true\nrisk = \"low\"\ncost = 20\n\n[strategies.parameters]\nsplit_positions = [\"sni\"]\ndisorder = true\n";
    let assets: [(&str, &[u8]); 5] = [
        ("adpi-cli.exe", b"new-cli"),
        ("adpi-service.exe", b"new-svc"),
        (SERVICE_FILE, release_service),
        (DOMAINS_FILE, new_domains),
        (STRATEGIES_FILE, new_strategies),
    ];
    let mut verified = BTreeMap::new();
    for (name, bytes) in assets {
        fs::write(staged.join(name), bytes).unwrap();
        verified.insert(name.to_owned(), sha256(bytes));
    }
    let plan = UpdatePlan {
        current: ReleaseVersion::new(0, 1, 0),
        target: ReleaseVersion::new(0, 2, 0),
        staged_path: staged.clone(),
        verified,
    };

    let mut installer = InstallRoot::new(&root).with_data_root(&data);
    fs::write(&user_path, b"version = 2").unwrap();
    let error = installer
        .install(&plan)
        .expect_err("invalid user source must block OTA");
    assert!(
        error.to_string().contains(adpi_config::DOMAINS_USER_FILE),
        "{error}"
    );
    assert!(!root.join("adpi-cli.exe").exists());
    fs::write(&user_path, user_domains).unwrap();
    installer.install(&plan).expect("data_root update succeeds");
    assert_eq!(fs::read(&user_path).unwrap(), user_domains);

    // Binaries in install_root, configs only in data_root.
    assert_eq!(fs::read(root.join("adpi-cli.exe")).unwrap(), b"new-cli");
    assert!(!root.join(STRATEGIES_FILE).exists());
    assert_eq!(
        fs::read_to_string(data.join(SERVICE_FILE)).unwrap(),
        user_service
    );
    assert_eq!(fs::read(data.join(DOMAINS_FILE)).unwrap(), new_domains);
    assert_eq!(
        fs::read(data.join(STRATEGIES_FILE)).unwrap(),
        new_strategies
    );

    // active.toml was refreshed with new domains/strategies over user service.toml.
    let reloaded = FileConfigStore::open(&data, Arc::new(SystemClock::new())).unwrap();
    let current = reloaded.current();
    assert_eq!(current.domains[1].pattern, "new.example.com");
    assert_eq!(current.domains[1].action, RuleAction::Exclude);
    assert_eq!(current.domains[2].pattern, "user.example.com");
    assert!(!reloaded.current().service.filter.udp);

    // Rollback restores previous data_root files and active.toml.
    installer.restore().expect("rollback succeeds");
    assert_eq!(fs::read(&user_path).unwrap(), user_domains);
    assert_eq!(
        fs::read_to_string(data.join(SERVICE_FILE)).unwrap(),
        user_service
    );
    assert_eq!(
        fs::read_to_string(data.join(DOMAINS_FILE)).unwrap(),
        old_domains
    );
    assert_eq!(
        fs::read_to_string(data.join(STRATEGIES_FILE)).unwrap(),
        old_strategies
    );
    let rolled_back = FileConfigStore::open(&data, Arc::new(SystemClock::new())).unwrap();
    assert_eq!(
        rolled_back.current().domains[0].pattern,
        "old-active.example.com"
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(data);
    let _ = fs::remove_dir_all(staged);
}

#[test]
fn data_root_update_merges_release_dns_pin_hosts_and_rolls_back() {
    let root = temp_dir("dns-pin-merge-install");
    let data = temp_dir("dns-pin-merge-data");
    let staged = temp_dir("dns-pin-merge-staged");

    let user_service = "\
# user comment preserved when unmodified, replaced on merge
version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = false
quic = false
narrow_inbound = false
ports = [80, 443]

[dns_pin]
enabled = true
hosts = [\"yt3.ggpht.com\"]
refresh_seconds = 120
";
    let old_domains =
        "version = 1\n\n[[rules]]\npattern = \"example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
    let old_strategies =
        "version = 1\n\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"low\"\ncost = 10\n\n[strategies.parameters]\nsplit_positions = [\"sni\"]\ndisorder = false\n";
    fs::write(data.join(SERVICE_FILE), user_service).unwrap();
    fs::write(data.join(DOMAINS_FILE), old_domains).unwrap();
    fs::write(data.join(STRATEGIES_FILE), old_strategies).unwrap();

    let store = FileConfigStore::open(&data, Arc::new(SystemClock::new())).unwrap();
    let mut initial_bundle = store.current().as_ref().clone();
    initial_bundle.domains[0].pattern = "old-active.example.com".to_owned();
    store.apply(initial_bundle).unwrap();
    assert!(data.join(ACTIVE_FILE_NAME).is_file());

    let release_service = b"\
version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = true
quic = false
narrow_inbound = false
ports = [80, 443]

[dns_pin]
enabled = true
hosts = [\"yt3.ggpht.com\", \"tr.rbxcdn.com\"]
refresh_seconds = 600
";
    let new_domains =
        b"version = 1\n\n[[rules]]\npattern = \"new.example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\"]\n";
    let new_strategies = b"version = 1\n\n[[strategies]]\nid = \"tls_multidisorder\"\nenabled = true\nrisk = \"low\"\ncost = 20\n\n[strategies.parameters]\nsplit_positions = [\"sni\"]\ndisorder = true\n";
    let assets: [(&str, &[u8]); 5] = [
        ("adpi-cli.exe", b"new-cli"),
        ("adpi-service.exe", b"new-svc"),
        (SERVICE_FILE, release_service),
        (DOMAINS_FILE, new_domains),
        (STRATEGIES_FILE, new_strategies),
    ];
    let mut verified = BTreeMap::new();
    for (name, bytes) in assets {
        fs::write(staged.join(name), bytes).unwrap();
        verified.insert(name.to_owned(), sha256(bytes));
    }
    let plan = UpdatePlan {
        current: ReleaseVersion::new(0, 1, 0),
        target: ReleaseVersion::new(0, 2, 0),
        staged_path: staged.clone(),
        verified,
    };

    let mut installer = InstallRoot::new(&root).with_data_root(&data);
    installer.install(&plan).expect("data_root update succeeds");

    let reloaded = FileConfigStore::open(&data, Arc::new(SystemClock::new())).unwrap();
    assert_eq!(
        reloaded.current().service.dns_pin.hosts,
        vec!["yt3.ggpht.com".to_owned(), "tr.rbxcdn.com".to_owned()]
    );
    assert!(!reloaded.current().service.filter.udp);
    assert_eq!(reloaded.current().service.dns_pin.refresh_seconds, 120);

    let updated_service = fs::read_to_string(data.join(SERVICE_FILE)).unwrap();
    let parsed_updated: adpi_config::ServiceConfig = toml::from_str(&updated_service).unwrap();
    assert_eq!(
        parsed_updated.dns_pin.hosts,
        vec!["yt3.ggpht.com".to_owned(), "tr.rbxcdn.com".to_owned()]
    );
    assert!(!parsed_updated.filter.udp);
    assert_eq!(parsed_updated.dns_pin.refresh_seconds, 120);

    installer.restore().expect("rollback succeeds");
    assert_eq!(
        fs::read_to_string(data.join(SERVICE_FILE)).unwrap(),
        user_service
    );
    let rolled_back = FileConfigStore::open(&data, Arc::new(SystemClock::new())).unwrap();
    assert_eq!(
        rolled_back.current().service.dns_pin.hosts,
        vec!["yt3.ggpht.com".to_owned()]
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(data);
    let _ = fs::remove_dir_all(staged);
}

#[test]
fn data_root_update_keeps_service_toml_byte_identical_when_dns_pin_disabled() {
    let root = temp_dir("dns-pin-disabled-install");
    let data = temp_dir("dns-pin-disabled-data");
    let staged = temp_dir("dns-pin-disabled-staged");

    let user_service = "\
# preserve exact bytes and comments
version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = false
quic = false
narrow_inbound = false
ports = [80, 443]

[dns_pin]
enabled = false
hosts = [\"yt3.ggpht.com\"]
refresh_seconds = 120
";
    let old_domains =
        "version = 1\n\n[[rules]]\npattern = \"example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_split\"]\n";
    let old_strategies =
        "version = 1\n\n[[strategies]]\nid = \"tls_split\"\nenabled = true\nrisk = \"low\"\ncost = 10\n\n[strategies.parameters]\nsplit_positions = [\"sni\"]\ndisorder = false\n";
    fs::write(data.join(SERVICE_FILE), user_service).unwrap();
    fs::write(data.join(DOMAINS_FILE), old_domains).unwrap();
    fs::write(data.join(STRATEGIES_FILE), old_strategies).unwrap();

    let release_service = b"\
version = 1

[filter]
ipv4 = true
ipv6 = false
tcp = true
udp = true
quic = false
narrow_inbound = false
ports = [80, 443]

[dns_pin]
enabled = true
hosts = [\"yt3.ggpht.com\", \"tr.rbxcdn.com\"]
refresh_seconds = 600
";
    let new_domains =
        b"version = 1\n\n[[rules]]\npattern = \"new.example.com\"\naction = \"allow\"\nstrategy_candidates = [\"tls_multidisorder\"]\n";
    let new_strategies = b"version = 1\n\n[[strategies]]\nid = \"tls_multidisorder\"\nenabled = true\nrisk = \"low\"\ncost = 20\n\n[strategies.parameters]\nsplit_positions = [\"sni\"]\ndisorder = true\n";
    let assets: [(&str, &[u8]); 5] = [
        ("adpi-cli.exe", b"new-cli"),
        ("adpi-service.exe", b"new-svc"),
        (SERVICE_FILE, release_service),
        (DOMAINS_FILE, new_domains),
        (STRATEGIES_FILE, new_strategies),
    ];
    let mut verified = BTreeMap::new();
    for (name, bytes) in assets {
        fs::write(staged.join(name), bytes).unwrap();
        verified.insert(name.to_owned(), sha256(bytes));
    }
    let plan = UpdatePlan {
        current: ReleaseVersion::new(0, 1, 0),
        target: ReleaseVersion::new(0, 2, 0),
        staged_path: staged.clone(),
        verified,
    };

    let mut installer = InstallRoot::new(&root).with_data_root(&data);
    installer.install(&plan).expect("data_root update succeeds");

    assert_eq!(
        fs::read_to_string(data.join(SERVICE_FILE)).unwrap(),
        user_service
    );

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(data);
    let _ = fs::remove_dir_all(staged);
}

#[test]
fn merge_release_dns_pin_hosts_skips_static_hosts_and_respects_max_cap() {
    let existing_with_static = "\
version = 1

[dns_pin]
enabled = true
hosts = [\"yt3.ggpht.com\"]
static_hosts = { \"tr.rbxcdn.com\" = \"1.2.3.4\" }
";
    let release_same_and_static = "\
version = 1

[dns_pin]
enabled = true
hosts = [\"YT3.GGPHT.COM\", \"TR.RBXCDN.COM\"]
";
    assert_eq!(
        merge_release_dns_pin_hosts(existing_with_static, release_same_and_static).unwrap(),
        None
    );

    let existing_at_cap = "\
version = 1

[dns_pin]
enabled = true
hosts = [\"a.example.com\", \"b.example.com\", \"c.example.com\", \"d.example.com\", \"e.example.com\", \"f.example.com\"]
static_hosts = { \"g.example.com\" = \"1.2.3.4\", \"h.example.com\" = \"1.2.3.5\" }
";
    let release_extra = "\
version = 1

[dns_pin]
enabled = true
hosts = [\"tr.rbxcdn.com\", \"yt3.ggpht.com\"]
";
    assert_eq!(
        merge_release_dns_pin_hosts(existing_at_cap, release_extra).unwrap(),
        None
    );

    let existing_one_below_cap = "\
version = 1

[dns_pin]
enabled = true
hosts = [\"a.example.com\", \"b.example.com\", \"c.example.com\", \"d.example.com\", \"e.example.com\"]
static_hosts = { \"g.example.com\" = \"1.2.3.4\", \"h.example.com\" = \"1.2.3.5\" }
";
    let release_two_new = "\
version = 1

[dns_pin]
enabled = true
hosts = [\"g.example.com\", \"new1.example.com\", \"NEW1.EXAMPLE.COM\", \"new2.example.com\"]
";
    let merged = merge_release_dns_pin_hosts(existing_one_below_cap, release_two_new)
        .unwrap()
        .expect("one remaining slot should merge one new host");
    let parsed: adpi_config::ServiceConfig = toml::from_str(&merged).unwrap();
    assert_eq!(
        parsed.dns_pin.hosts.len() + parsed.dns_pin.static_hosts.len(),
        adpi_config::DNS_PIN_MAX_HOSTS
    );
    assert_eq!(
        parsed.dns_pin.hosts,
        vec![
            "a.example.com",
            "b.example.com",
            "c.example.com",
            "d.example.com",
            "e.example.com",
            "new1.example.com",
        ]
    );
}

#[test]
fn setup_release_metadata_rejects_invalid_manifests() {
    let url =
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v1.4.0/AdaptiveDPI-Setup.exe";
    let digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let make_json = |size: u64, extra_field: &str, extra_asset: &str| {
        format!(
            r#"{{
                "version": "1.4.0",
                "channel": "stable",
                {extra_field}
                "assets": [
                    {{"name": "AdaptiveDPI-Setup.exe", "url": "{url}", "size": {size}}}
                    {extra_asset}
                ],
                "checksums": {{"AdaptiveDPI-Setup.exe": "{digest}"}},
                "attestation": {{
                    "predicate_type": "https://adaptivedpi.local/release/v1",
                    "subjects": [{{"name": "AdaptiveDPI-Setup.exe", "sha256": "{digest}"}}],
                    "signature": "sig"
                }}
            }}"#
        )
    };

    // Valid baseline
    assert!(SetupReleaseMetadata::from_json(make_json(1024, "", "").as_bytes()).is_ok());

    // size == 0
    assert!(matches!(
        SetupReleaseMetadata::from_json(make_json(0, "", "").as_bytes()),
        Err(UpdateError::EmptyAsset(_))
    ));

    // size > MAX_SETUP_ASSET_BYTES
    assert!(matches!(
        SetupReleaseMetadata::from_json(make_json(MAX_SETUP_ASSET_BYTES + 1, "", "").as_bytes()),
        Err(UpdateError::ResponseTooLarge { .. })
    ));

    // unknown extra field
    assert!(matches!(
        SetupReleaseMetadata::from_json(make_json(1024, r#""unknown": true,"#, "").as_bytes()),
        Err(UpdateError::Parse(_))
    ));

    // extra asset
    let extra = format!(r#", {{"name": "extra.exe", "url": "{url}", "size": 12}}"#);
    assert!(matches!(
        SetupReleaseMetadata::from_json(make_json(1024, "", &extra).as_bytes()),
        Err(UpdateError::AttestationMismatch { .. })
    ));
}
