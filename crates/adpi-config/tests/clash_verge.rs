//! Unit tests for the pure Clash Verge `.yaml` direct-rules patcher.

use adpi_config::clash_verge::{
    classify_domain_group, collect_direct_rules, collect_target_rules, detect_fallback_group,
    inspect_clash_profile, patch_clash_profile, patch_clash_profile_with_fallback,
    restore_clash_profile, select_health_check_url, ClashPatchError, ClashServiceGroup,
    CLASH_ADAPTIVE_GROUP_NAME, CLASH_BLOCK_BEGIN, CLASH_BLOCK_END, CLASH_GROUP_BLOCK_BEGIN,
    CLASH_GROUP_BLOCK_END,
};
use adpi_config::{DomainRule, RuleAction};

fn allow_rule(pattern: &str, exclusions: &[&str]) -> DomainRule {
    DomainRule {
        pattern: pattern.to_owned(),
        action: RuleAction::Allow,
        strategy_candidates: Vec::new(),
        exclusions: exclusions.iter().map(|s| (*s).to_owned()).collect(),
        group: None,
        no_direct: false,
        quic_action: None,
    }
}

fn exclude_rule(pattern: &str) -> DomainRule {
    DomainRule {
        pattern: pattern.to_owned(),
        action: RuleAction::Exclude,
        strategy_candidates: Vec::new(),
        exclusions: Vec::new(),
        group: None,
        no_direct: false,
        quic_action: None,
    }
}

#[test]
fn collect_direct_rules_emits_exact_suffix_and_cidr_sorted_and_deduped() {
    let rules = vec![
        allow_rule("youtube.com", &[]),
        allow_rule("youtube.com", &[]),
        allow_rule("*.googlevideo.com", &[]),
        allow_rule("192.0.2.0/24", &[]),
        allow_rule("discord.com", &[]),
    ];

    let direct = collect_direct_rules(&rules);
    assert_eq!(
        direct,
        vec![
            "DOMAIN,discord.com,DIRECT",
            "DOMAIN,youtube.com,DIRECT",
            "DOMAIN-SUFFIX,googlevideo.com,DIRECT",
            "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
        ]
    );
}

#[test]
fn collect_direct_rules_never_emits_excluded_exact_or_wildcard_suffix() {
    let rules = vec![
        allow_rule("blocked.example", &[]),
        exclude_rule("blocked.example"),
        allow_rule("*.example.org", &[]),
        exclude_rule("sub.example.org"),
        allow_rule("*.safe.test", &["private.safe.test"]),
        allow_rule("ok.example.net", &[]),
        exclude_rule("*.example.net"),
        allow_rule("clean.test", &[]),
    ];

    let direct = collect_direct_rules(&rules);
    assert_eq!(direct, vec!["DOMAIN,clean.test,DIRECT"]);
}

#[test]
fn patch_inserts_managed_block_at_top_preserving_secrets_and_comments_byte_for_byte() {
    let original = concat!(
        "secret: \"super-secret-token-123\"\n",
        "proxies:\n",
        "  - name: \"node-a\"\n",
        "    type: vless\n",
        "    uuid: \"00000000-0000-0000-0000-000000000001\"\n",
        "# user comment preserved\n",
        "rules:\n",
        "  - DOMAIN,keep.me,PROXY\n",
        "  - MATCH,PROXY\n",
    );
    let rules = vec!["DOMAIN,youtube.com,DIRECT".to_owned()];

    let outcome = patch_clash_profile(original, &rules).expect("patch succeeds");
    assert!(outcome.changed);
    assert_eq!(outcome.rule_count, 1);

    let begin_pos = outcome.yaml.find(CLASH_BLOCK_BEGIN).expect("begin marker");
    let end_pos = outcome.yaml.find(CLASH_BLOCK_END).expect("end marker");
    let keep_pos = outcome
        .yaml
        .find("  - DOMAIN,keep.me,PROXY\n")
        .expect("user rule preserved");
    let match_pos = outcome
        .yaml
        .find("  - MATCH,PROXY\n")
        .expect("MATCH preserved");
    assert!(begin_pos < end_pos);
    assert!(end_pos < keep_pos);
    assert!(keep_pos < match_pos);
    assert!(outcome.yaml.starts_with(concat!(
        "secret: \"super-secret-token-123\"\n",
        "proxies:\n",
        "  - name: \"node-a\"\n",
        "    type: vless\n",
        "    uuid: \"00000000-0000-0000-0000-000000000001\"\n",
        "# user comment preserved\n",
        "rules:\n",
    )));

    // Idempotent re-patch reports changed == false and identical bytes.
    let second = patch_clash_profile(&outcome.yaml, &rules).expect("re-patch succeeds");
    assert!(!second.changed);
    assert_eq!(second.yaml, outcome.yaml);
    assert_eq!(second.rule_count, 1);

    // Restore returns original YAML byte-for-byte.
    let restored = restore_clash_profile(&outcome.yaml).expect("restore succeeds");
    assert!(restored.changed);
    assert_eq!(restored.removed_rules, 1);
    assert_eq!(restored.yaml, original);
}

#[test]
fn patch_handles_crlf_empty_rules_and_missing_rules_section() {
    let empty_crlf = "secret: s\r\nrules: []\r\n";
    let rules = vec!["DOMAIN,a.example,DIRECT".to_owned()];
    let patched = patch_clash_profile(empty_crlf, &rules).expect("patch empty rules");
    assert!(patched.changed);
    assert!(patched.yaml.contains("\r\n  # BEGIN AdaptiveDPI\r\n"));
    assert!(patched.yaml.contains("\r\n  - DOMAIN,a.example,DIRECT\r\n"));
    assert!(patched.yaml.contains("\r\n  # END AdaptiveDPI\r\n"));

    let no_rules = "secret: s\nproxies: []\n";
    let patched_missing = patch_clash_profile(no_rules, &rules).expect("append rules section");
    assert!(patched_missing.changed);
    assert!(patched_missing.yaml.starts_with(no_rules));
    let status = inspect_clash_profile(&patched_missing.yaml).expect("inspect");
    assert!(status.patched);
    assert!(status.has_rules_section);
    assert_eq!(status.managed_rule_count, 1);
    assert!(!status.malformed_markers);
}

#[test]
fn patch_detects_existing_four_space_indent_and_updates_in_place() {
    let yaml = "rules:\n    - MATCH,PROXY\n";
    let first = patch_clash_profile(yaml, &["DOMAIN,a.test,DIRECT".to_owned()]).unwrap();
    assert!(first.yaml.contains("    # BEGIN AdaptiveDPI\n"));
    assert!(first.yaml.contains("    - DOMAIN,a.test,DIRECT\n"));

    let second = patch_clash_profile(
        &first.yaml,
        &[
            "DOMAIN,a.test,DIRECT".to_owned(),
            "DOMAIN,b.test,DIRECT".to_owned(),
        ],
    )
    .unwrap();
    assert!(second.changed);
    assert_eq!(second.rule_count, 2);
    assert!(second.yaml.ends_with("    - MATCH,PROXY\n"));
}

#[test]
fn patch_and_restore_reject_binary_malformed_markers_and_bad_rules() {
    assert_eq!(
        patch_clash_profile("rules:\n\0", &[]),
        Err(ClashPatchError::BinaryContent)
    );
    assert!(matches!(
        patch_clash_profile(
            "rules:\n  - DOMAIN,a,DIRECT\r\n",
            &["DOMAIN,b\n,DIRECT".to_owned()]
        ),
        Err(ClashPatchError::InvalidRule(_))
    ));
    let unterminated = format!("rules:\n  {CLASH_BLOCK_BEGIN}\n  - MATCH,PROXY\n");
    assert!(matches!(
        patch_clash_profile(&unterminated, &[]),
        Err(ClashPatchError::MalformedMarkers(_))
    ));
    assert!(matches!(
        restore_clash_profile(&unterminated),
        Err(ClashPatchError::MalformedMarkers(_))
    ));
    let status = inspect_clash_profile(&unterminated).expect("inspect reports malformed");
    assert!(status.malformed_markers);
    assert!(!status.patched);

    let tab_indented = "rules:\n\t- MATCH,PROXY\n";
    assert!(matches!(
        patch_clash_profile(tab_indented, &[]),
        Err(ClashPatchError::InvalidRulesSection(_))
    ));

    let unclosed_flow = "rules: [DOMAIN,a,DIRECT\n";
    assert!(matches!(
        patch_clash_profile(unclosed_flow, &[]),
        Err(ClashPatchError::InvalidRulesSection(_))
    ));
}

#[test]
fn collect_direct_rules_omits_overlapping_excluded_cidrs() {
    let rules = vec![
        allow_rule("192.0.2.0/24", &[]),
        exclude_rule("192.0.2.128/25"),
        allow_rule("198.51.100.0/24", &[]),
        exclude_rule("198.51.100.5"),
        allow_rule("203.0.113.0/24", &[]),
    ];
    let direct = collect_direct_rules(&rules);
    assert_eq!(direct, vec!["IP-CIDR,203.0.113.0/24,DIRECT,no-resolve"]);
}

#[test]
fn patch_handles_empty_flow_with_attached_comment_and_rejects_bad_rules_syntax() {
    let empty_comment = "rules: []#note\n";
    let ok = patch_clash_profile(empty_comment, &["DOMAIN,a.test,DIRECT".to_owned()])
        .expect("empty flow array with attached comment");
    assert!(ok.changed);
    assert!(ok.yaml.contains("  - DOMAIN,a.test,DIRECT\n"));

    let quoted_flow = "rules: [\"DOMAIN,a,DIRECT\", 'MATCH,PROXY']\n";
    assert!(matches!(
        patch_clash_profile(quoted_flow, &[]),
        Err(ClashPatchError::InvalidRulesSection(_))
    ));

    let scalar = "rules: foo\n";
    assert!(matches!(
        patch_clash_profile(scalar, &[]),
        Err(ClashPatchError::InvalidRulesSection(_))
    ));

    let mapping = "rules:\n  key: value\n";
    assert!(matches!(
        patch_clash_profile(mapping, &[]),
        Err(ClashPatchError::InvalidRulesSection(_))
    ));
}

#[test]
fn rejects_nested_multiple_and_orphaned_end_markers() {
    let nested = format!("rules:\n  {CLASH_BLOCK_BEGIN}\n  {CLASH_BLOCK_BEGIN}\n  {CLASH_BLOCK_END}\n  {CLASH_BLOCK_END}\n");
    assert!(matches!(
        patch_clash_profile(&nested, &[]),
        Err(ClashPatchError::MalformedMarkers(_))
    ));

    let multiple = format!("rules:\n  {CLASH_BLOCK_BEGIN}\n  {CLASH_BLOCK_END}\n  {CLASH_BLOCK_BEGIN}\n  {CLASH_BLOCK_END}\n");
    assert!(matches!(
        patch_clash_profile(&multiple, &[]),
        Err(ClashPatchError::MalformedMarkers(_))
    ));

    let orphan_end = format!("rules:\n  {CLASH_BLOCK_END}\n");
    assert!(matches!(
        patch_clash_profile(&orphan_end, &[]),
        Err(ClashPatchError::MalformedMarkers(_))
    ));
    assert!(matches!(
        restore_clash_profile(&orphan_end),
        Err(ClashPatchError::MalformedMarkers(_))
    ));
}

#[test]
fn service_group_classification_defaults_and_health_url() {
    assert!(!ClashServiceGroup::DEFAULT_CLASH.contains(&ClashServiceGroup::Youtube));
    assert_eq!(
        ClashServiceGroup::parse("twitter"),
        Some(ClashServiceGroup::X)
    );
    assert_eq!(
        ClashServiceGroup::parse("YOUTUBE"),
        Some(ClashServiceGroup::Youtube)
    );
    assert_eq!(ClashServiceGroup::parse("unknown"), None);

    assert_eq!(
        classify_domain_group("*.discord.com"),
        ClashServiceGroup::Discord
    );
    assert_eq!(
        classify_domain_group("cdn.discordapp.net."),
        ClashServiceGroup::Discord
    );
    assert_eq!(
        classify_domain_group("*.rbxcdn.com"),
        ClashServiceGroup::Roblox
    );
    assert_eq!(
        classify_domain_group("roblox-api.arkoselabs.com"),
        ClashServiceGroup::Roblox
    );
    assert_eq!(classify_domain_group("x.com"), ClashServiceGroup::X);
    assert_eq!(classify_domain_group("pbs.twimg.com"), ClashServiceGroup::X);
    assert_eq!(
        classify_domain_group("github.com"),
        ClashServiceGroup::Github
    );
    assert_eq!(
        classify_domain_group("*.googlevideo.com"),
        ClashServiceGroup::Youtube
    );
    assert_eq!(
        classify_domain_group("youtube.com"),
        ClashServiceGroup::Youtube
    );
    assert_eq!(
        classify_domain_group("my.custom.example"),
        ClashServiceGroup::Other
    );

    assert_eq!(
        select_health_check_url(&[ClashServiceGroup::Youtube, ClashServiceGroup::Discord]),
        "https://discord.com/robots.txt"
    );
    assert_eq!(
        select_health_check_url(&[ClashServiceGroup::X]),
        "https://x.com/robots.txt"
    );
    assert_eq!(
        select_health_check_url(&[ClashServiceGroup::Roblox]),
        "https://www.roblox.com/robots.txt"
    );
    assert_eq!(
        select_health_check_url(&[ClashServiceGroup::Youtube]),
        "https://www.youtube.com/generate_204"
    );
}

#[test]
fn detect_fallback_group_respects_priority_and_skips_managed() {
    let yaml_rocket = concat!(
        "proxy-groups:\n",
        "  - name: '🛡️ AdaptiveDPI'\n",
        "    type: fallback\n",
        "  - name: Auto\n",
        "    type: url-test\n",
        "  - name: \"🚀 Proxy\" # primary\n",
        "    type: select\n",
    );
    assert_eq!(
        detect_fallback_group(yaml_rocket),
        Some("🚀 Proxy".to_owned())
    );

    let yaml_select = concat!(
        "proxy-groups:\n",
        "  - name: Fast\n",
        "    type: url-test\n",
        "  - name: MainSelect\n",
        "    type: select\n",
    );
    assert_eq!(
        detect_fallback_group(yaml_select),
        Some("MainSelect".to_owned())
    );

    let yaml_first = concat!(
        "proxy-groups:\n",
        "  - name: OnlyFallback\n",
        "    type: fallback\n",
    );
    assert_eq!(
        detect_fallback_group(yaml_first),
        Some("OnlyFallback".to_owned())
    );
}

#[test]
fn patch_with_fallback_handles_both_section_orders_idempotency_and_restore() {
    let rules = vec![
        allow_rule("discord.com", &[]),
        allow_rule("*.youtube.com", &[]),
        allow_rule("*.rbxcdn.com", &[]),
        allow_rule("198.51.100.0/24", &[]),
    ];

    let groups_first = concat!(
        "secret: \"s3cr3t\"\n",
        "proxy-groups:\n",
        "  - name: '🚀 Proxy'\n",
        "    type: select\n",
        "    proxies:\n",
        "      - node-1\n",
        "rules:\n",
        "  - MATCH,🚀 Proxy\n",
    );
    let out1 =
        patch_clash_profile_with_fallback(groups_first, &rules, &ClashServiceGroup::DEFAULT_CLASH)
            .expect("patch groups first");
    assert!(out1.changed);
    assert!(out1.has_adaptive_group);
    assert_eq!(out1.target, CLASH_ADAPTIVE_GROUP_NAME);
    assert_eq!(out1.fallback_group.as_deref(), Some("🚀 Proxy"));
    assert_eq!(out1.rule_count, 3);
    assert!(!out1.yaml.contains("youtube.com"));
    assert!(out1
        .yaml
        .contains(&format!("  {CLASH_GROUP_BLOCK_BEGIN}\n")));
    assert!(out1.yaml.contains("  - name: '🛡️ AdaptiveDPI'\n"));
    assert!(out1
        .yaml
        .contains("  - 'DOMAIN,discord.com,🛡️ AdaptiveDPI'\n"));
    assert!(out1
        .yaml
        .contains("  - 'DOMAIN-SUFFIX,rbxcdn.com,🛡️ AdaptiveDPI'\n"));
    assert!(out1
        .yaml
        .contains("  - 'IP-CIDR,198.51.100.0/24,🛡️ AdaptiveDPI,no-resolve'\n"));

    // Idempotent second run.
    let out1_again =
        patch_clash_profile_with_fallback(&out1.yaml, &rules, &ClashServiceGroup::DEFAULT_CLASH)
            .expect("idempotent re-patch");
    assert!(!out1_again.changed);
    assert_eq!(out1_again.yaml, out1.yaml);

    // Inspect reports active services and fallback group.
    let status = inspect_clash_profile(&out1.yaml).expect("inspect");
    assert!(status.patched);
    assert!(status.has_proxy_groups_section);
    assert!(status.has_adaptive_group);
    assert_eq!(status.fallback_group.as_deref(), Some("🚀 Proxy"));
    assert_eq!(status.active_services, vec!["discord", "other", "roblox"]);
    assert!(!status.malformed_markers);

    // Switching selected services updates both blocks in place.
    let out_yt =
        patch_clash_profile_with_fallback(&out1.yaml, &rules, &[ClashServiceGroup::Youtube])
            .expect("switch to youtube");
    assert!(out_yt.changed);
    assert_eq!(out_yt.rule_count, 1);
    assert!(out_yt.yaml.contains("https://www.youtube.com/generate_204"));
    let yt_status = inspect_clash_profile(&out_yt.yaml).expect("inspect yt");
    assert_eq!(yt_status.active_services, vec!["youtube"]);

    // Restore removes both blocks byte-for-byte.
    let restored = restore_clash_profile(&out_yt.yaml).expect("restore");
    assert!(restored.changed);
    assert_eq!(restored.removed_rules, 1);
    assert_eq!(restored.yaml, groups_first);

    // Rules appearing BEFORE proxy-groups.
    let rules_first = concat!(
        "rules:\n",
        "  - MATCH,Proxy\n",
        "proxy-groups:\n",
        "  - name: Proxy\n",
        "    type: select\n",
    );
    let out2 =
        patch_clash_profile_with_fallback(rules_first, &rules, &[ClashServiceGroup::Discord])
            .expect("patch rules first");
    assert!(out2.changed);
    assert!(out2.has_adaptive_group);
    assert_eq!(out2.fallback_group.as_deref(), Some("Proxy"));
    let restored2 = restore_clash_profile(&out2.yaml).expect("restore rules first");
    assert_eq!(restored2.yaml, rules_first);
}

#[test]
fn upgrade_old_direct_patch_and_fallback_when_no_proxy_groups() {
    let rules = vec![allow_rule("discord.com", &[])];
    let old_yaml = concat!(
        "proxy-groups:\n",
        "  - name: Proxy\n",
        "    type: select\n",
        "rules:\n",
        "  # BEGIN AdaptiveDPI\n",
        "  - DOMAIN,discord.com,DIRECT\n",
        "  # END AdaptiveDPI\n",
        "  - MATCH,Proxy\n",
    );
    let old_status = inspect_clash_profile(old_yaml).expect("inspect old");
    assert!(old_status.patched);
    assert!(!old_status.has_adaptive_group);
    assert_eq!(old_status.fallback_group.as_deref(), Some("Proxy"));
    assert_eq!(old_status.active_services, vec!["discord"]);

    let upgraded =
        patch_clash_profile_with_fallback(old_yaml, &rules, &ClashServiceGroup::DEFAULT_CLASH)
            .expect("upgrade");
    assert!(upgraded.changed);
    assert!(upgraded.has_adaptive_group);
    assert!(upgraded.yaml.contains(CLASH_GROUP_BLOCK_BEGIN));
    assert!(upgraded.yaml.contains(CLASH_GROUP_BLOCK_END));
    assert!(upgraded
        .yaml
        .contains("  - 'DOMAIN,discord.com,🛡️ AdaptiveDPI'\n"));

    // Without proxy-groups:, gracefully falls back to DIRECT.
    let no_groups = "rules:\n  - MATCH,PROXY\n";
    let direct =
        patch_clash_profile_with_fallback(no_groups, &rules, &ClashServiceGroup::DEFAULT_CLASH)
            .expect("direct fallback");
    assert!(!direct.has_adaptive_group);
    assert_eq!(direct.target, "DIRECT");
    assert!(direct.yaml.contains("  - DOMAIN,discord.com,DIRECT\n"));

    // Broken proxy-group marker marks profile malformed.
    let broken_group = format!("proxy-groups:\n  {CLASH_GROUP_BLOCK_BEGIN}\nrules:\n");
    let broken_status = inspect_clash_profile(&broken_group).expect("inspect broken group");
    assert!(broken_status.malformed_markers);
    assert!(!broken_status.has_adaptive_group);

    let filtered = collect_target_rules(
        &rules,
        CLASH_ADAPTIVE_GROUP_NAME,
        &[ClashServiceGroup::Roblox],
    );
    assert!(filtered.is_empty());
}

#[test]
fn fallback_handles_zero_and_four_space_indents_and_crlf_roundtrip() {
    let rules = vec![allow_rule("discord.com", &[])];

    // 0-space indent in proxy-groups:.
    let zero_indent = "proxy-groups:\n- name: Proxy\n  type: select\nrules:\n- MATCH,Proxy\n";
    let out0 =
        patch_clash_profile_with_fallback(zero_indent, &rules, &ClashServiceGroup::DEFAULT_CLASH)
            .expect("0-space indent");
    assert!(out0.has_adaptive_group);
    assert!(out0
        .yaml
        .contains(&format!("{CLASH_GROUP_BLOCK_BEGIN}\n- name:")));
    assert_eq!(
        restore_clash_profile(&out0.yaml).expect("restore 0").yaml,
        zero_indent
    );

    // 4-space indent in proxy-groups:.
    let four_indent =
        "proxy-groups:\n    - name: Proxy\n      type: select\nrules:\n    - MATCH,Proxy\n";
    let out4 =
        patch_clash_profile_with_fallback(four_indent, &rules, &ClashServiceGroup::DEFAULT_CLASH)
            .expect("4-space indent");
    assert!(out4.has_adaptive_group);
    assert!(out4
        .yaml
        .contains(&format!("    {CLASH_GROUP_BLOCK_BEGIN}\n")));
    assert_eq!(
        restore_clash_profile(&out4.yaml).expect("restore 4").yaml,
        four_indent
    );

    // CRLF roundtrip.
    let crlf_yaml =
        "proxy-groups:\r\n  - name: Proxy\r\n    type: select\r\nrules:\r\n  - MATCH,Proxy\r\n";
    let out_crlf =
        patch_clash_profile_with_fallback(crlf_yaml, &rules, &ClashServiceGroup::DEFAULT_CLASH)
            .expect("crlf patch");
    assert!(out_crlf.yaml.contains("\r\n"));
    assert!(!out_crlf.yaml.replace("\r\n", "").contains('\n'));
    let restored = restore_clash_profile(&out_crlf.yaml).expect("crlf restore");
    assert_eq!(restored.yaml, crlf_yaml);

    // Tab-indented proxy-groups: is rejected.
    let tab_groups = "proxy-groups:\n\t- name: Proxy\n\t  type: select\nrules:\n  - MATCH,Proxy\n";
    assert!(matches!(
        patch_clash_profile_with_fallback(tab_groups, &rules, &ClashServiceGroup::DEFAULT_CLASH),
        Err(ClashPatchError::InvalidRulesSection(_))
    ));
}

#[test]
fn detect_fallback_decodes_unicode_escapes_quotes_key_order_and_flow_style() {
    let unicode_escaped = concat!(
        "proxy-groups:\n",
        "  - name: \"\\uD83D\\uDE80 Proxy\"\n",
        "    type: select\n",
    );
    assert_eq!(
        detect_fallback_group(unicode_escaped),
        Some("🚀 Proxy".to_owned())
    );

    let u8_escaped = concat!(
        "proxy-groups:\n",
        "  - name: \"\\U0001F680 Proxy\"\n",
        "    type: select\n",
    );
    assert_eq!(
        detect_fallback_group(u8_escaped),
        Some("🚀 Proxy".to_owned())
    );

    // Single quote inside fallback group name is escaped in output YAML.
    let quoted_name = concat!(
        "proxy-groups:\n",
        "  - name: 'Team''s Select'\n",
        "    type: select\n",
        "rules:\n",
        "  - MATCH,DIRECT\n",
    );
    let out = patch_clash_profile_with_fallback(
        quoted_name,
        &[allow_rule("discord.com", &[])],
        &ClashServiceGroup::DEFAULT_CLASH,
    )
    .expect("patch quoted name");
    assert!(out.yaml.contains("- 'Team''s Select'\n"));
    let st = inspect_clash_profile(&out.yaml).expect("inspect quoted");
    assert_eq!(st.fallback_group.as_deref(), Some("Team's Select"));

    // Nested proxies: list items must not close group before type: appears;
    // type: before name: and flow-style must also be detected.
    let complex_order = concat!(
        "proxy-groups:\n",
        "  - name: FirstFallback\n",
        "    proxies:\n",
        "      - node-a\n",
        "      - node-b\n",
        "    type: url-test\n",
        "  - type: select\n",
        "    name: TypeFirstSelect\n",
        "---\n",
        "ignored: true\n",
    );
    assert_eq!(
        detect_fallback_group(complex_order),
        Some("TypeFirstSelect".to_owned())
    );

    let flow_style = concat!(
        "proxy-groups:\n",
        "  - { name: 'AutoNode', type: url-test }\n",
        "  - { type: 'select', name: 'FlowSelect' }\n",
    );
    assert_eq!(
        detect_fallback_group(flow_style),
        Some("FlowSelect".to_owned())
    );

    // Control characters and Unicode line separators are rejected as unsafe.
    let bad_ctrl = "proxy-groups:\n  - name: \"Bad\\nName\"\n    type: select\n";
    assert_eq!(detect_fallback_group(bad_ctrl), None);
    let bad_ls = "proxy-groups:\n  - name: \"Bad\\u2028Name\"\n    type: select\n";
    assert_eq!(detect_fallback_group(bad_ls), None);
    let bad_unknown = "proxy-groups:\n  - name: \"Bad\\qName\"\n    type: select\n";
    assert_eq!(detect_fallback_group(bad_unknown), None);
}

#[test]
fn overlapping_rule_and_group_markers_are_rejected_without_panicking() {
    let overlapping = format!(
        "proxy-groups:\n  {CLASH_GROUP_BLOCK_BEGIN}\n  {CLASH_BLOCK_BEGIN}\n  {CLASH_GROUP_BLOCK_END}\n  {CLASH_BLOCK_END}\n"
    );
    let status = inspect_clash_profile(&overlapping).expect("inspect overlapping");
    assert!(status.malformed_markers);
    assert!(!status.patched);
    assert!(!status.has_adaptive_group);

    assert!(matches!(
        patch_clash_profile_with_fallback(
            &overlapping,
            &[allow_rule("discord.com", &[])],
            &ClashServiceGroup::DEFAULT_CLASH,
        ),
        Err(ClashPatchError::MalformedMarkers(_))
    ));
    assert!(matches!(
        restore_clash_profile(&overlapping),
        Err(ClashPatchError::MalformedMarkers(_))
    ));
}

#[test]
fn shipped_domains_toml_allow_rules_classify_as_expected() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/domains.toml"
    ))
    .expect("read config/domains.toml");
    let parsed = adpi_config::parse_domains_file(&raw).expect("parse config/domains.toml");
    let allow_rules: Vec<_> = parsed
        .rules
        .iter()
        .filter(|r| r.action == RuleAction::Allow)
        .collect();
    assert!(!allow_rules.is_empty());

    let with_yt = collect_target_rules(
        &parsed.rules,
        CLASH_ADAPTIVE_GROUP_NAME,
        &ClashServiceGroup::ALL,
    );
    let without_yt = collect_target_rules(
        &parsed.rules,
        CLASH_ADAPTIVE_GROUP_NAME,
        &ClashServiceGroup::DEFAULT_CLASH,
    );
    assert!(
        with_yt.len() > without_yt.len(),
        "default clash must exclude YouTube rules"
    );
    assert!(!without_yt
        .iter()
        .any(|r| r.contains("youtube") || r.contains("googlevideo")));
}

#[test]
fn utf8_bom_is_handled_and_preserved_across_inspect_patch_and_restore() {
    let input =
        "\u{FEFF}proxy-groups:\n  - name: Proxy\n    type: select\nrules:\n  - MATCH,Proxy\n";
    let status = inspect_clash_profile(input).expect("inspect with BOM");
    assert!(status.has_rules_section);
    assert!(status.has_proxy_groups_section);
    assert_eq!(status.fallback_group.as_deref(), Some("Proxy"));

    let rules = vec![allow_rule("discord.com", &[])];
    let patched = patch_clash_profile_with_fallback(input, &rules, &[ClashServiceGroup::Discord])
        .expect("patch with BOM");
    assert!(patched.changed);
    assert!(patched.yaml.starts_with('\u{FEFF}'));
    assert!(patched.has_adaptive_group);
    assert!(patched.yaml.contains(CLASH_BLOCK_BEGIN));
    assert!(patched.yaml.contains(CLASH_GROUP_BLOCK_BEGIN));

    let restored = restore_clash_profile(&patched.yaml).expect("restore with BOM");
    assert!(restored.changed);
    assert_eq!(restored.yaml, input);

    let legacy = patch_clash_profile(input, &["DOMAIN,discord.com,DIRECT".to_owned()])
        .expect("legacy patch with BOM");
    assert!(legacy.yaml.starts_with('\u{FEFF}'));
    assert!(legacy.yaml.contains(CLASH_BLOCK_BEGIN));
}

#[test]
fn plain_scalars_with_apostrophes_and_flow_mappings_parse_cleanly() {
    let yaml = "\
proxy-groups:
  - { name: Bob's Proxy # main
    , type: select, proxies: [Node1, Node2] }
  - name: Alice's Group # secondary
    type: url-test
    proxies: [Node3]
rules:
  - MATCH,DIRECT
";
    assert_eq!(detect_fallback_group(yaml).as_deref(), Some("Bob's Proxy"));

    let yaml_quoted_flow = "\
proxy-groups:
  - { \"name\": \"Carol's Node\", \"type\": \"select\", \"proxies\": [\"A\", \"B\"] }
rules:
  - MATCH,DIRECT
";
    assert_eq!(
        detect_fallback_group(yaml_quoted_flow).as_deref(),
        Some("Carol's Node")
    );
}

#[test]
fn multiline_flow_mapping_and_nested_keys_are_handled() {
    let yaml = "\
proxy-groups:
  - {
      name: MultiLineSelect,
      type: select,
      proxies: [A, B],
    }
rules:
  - MATCH,DIRECT
";
    assert_eq!(
        detect_fallback_group(yaml).as_deref(),
        Some("MultiLineSelect")
    );

    let nested = "\
proxy-groups:
  - name: OuterGroup
    extra:
      name: WrongNestedName
      type: select
    type: url-test
  - name: RealSelect
    type: select
rules:
  - MATCH,DIRECT
";
    assert_eq!(detect_fallback_group(nested).as_deref(), Some("RealSelect"));
}

#[test]
fn yaml_block_scalars_aliases_tags_anchors_and_escapes() {
    let yaml = "\
proxy-groups:
  - name: |
      NotValid
    type: select
  - name: |-
      AlsoNotValid
    type: select
  - name: >2+
      Folded
    type: select
  - name: *alias_name
    type: select
  - name: !custom_tag value
    type: select
  - name: &empty_anchor
    type: select
  - name: &good_anchor \"Anchored\\ Space\\_NBSP\"
    type: select
rules:
  - MATCH,DIRECT
";
    assert_eq!(
        detect_fallback_group(yaml).as_deref(),
        Some("Anchored Space\u{00A0}NBSP")
    );
}

#[test]
fn duplicate_unmanaged_adaptive_group_is_rejected() {
    let yaml = format!(
        "proxy-groups:\n  - name: '{CLASH_ADAPTIVE_GROUP_NAME}'\n    type: select\n  - name: Proxy\n    type: select\nrules:\n  - MATCH,Proxy\n"
    );
    let rules = vec![allow_rule("discord.com", &[])];
    let err = patch_clash_profile_with_fallback(&yaml, &rules, &[ClashServiceGroup::Discord])
        .expect_err("duplicate unmanaged adaptive group must fail");
    assert!(matches!(err, ClashPatchError::MalformedMarkers(_)));
}

#[test]
fn youtube_extended_domains_and_github_health_url() {
    for domain in [
        "youtubei.googleapis.com",
        "youtube.googleapis.com",
        "yt.be",
        "youtubekids.com",
        "withyoutube.com",
        "youtube-ui.l.google.com",
    ] {
        assert_eq!(
            classify_domain_group(domain),
            ClashServiceGroup::Youtube,
            "expected {domain} to classify as Youtube"
        );
    }
    assert_eq!(
        select_health_check_url(&[ClashServiceGroup::Github]),
        "https://github.com/robots.txt"
    );
}

#[test]
fn rules_doc_marker_and_null_or_tilde_headers() {
    for header in ["rules: null", "rules: ~", "rules: NULL"] {
        let yaml = format!("{header}\n---\nother: value\n");
        let patched = patch_clash_profile(&yaml, &["DOMAIN,discord.com,DIRECT".to_owned()])
            .expect("patch null/tilde rules");
        assert!(patched.changed);
        assert!(patched.yaml.contains(CLASH_BLOCK_BEGIN));
        assert!(patched.yaml.contains("DOMAIN,discord.com,DIRECT"));
        assert!(patched.yaml.contains("---\nother: value\n"));
    }

    let with_doc_end = "rules:\n  - MATCH,DIRECT\n...\n";
    let patched = patch_clash_profile(with_doc_end, &["DOMAIN,discord.com,DIRECT".to_owned()])
        .expect("patch rules terminated by doc marker");
    assert!(patched.changed);
    assert!(patched.yaml.contains("...\n"));
}

#[test]
fn legacy_patch_removes_stale_managed_group_and_empty_rules_skips_group() {
    let base = "proxy-groups:\n  - name: Proxy\n    type: select\nrules:\n  - MATCH,Proxy\n";
    let rules = vec![allow_rule("discord.com", &[])];
    let with_group = patch_clash_profile_with_fallback(base, &rules, &[ClashServiceGroup::Discord])
        .expect("patch with group");
    assert!(with_group.has_adaptive_group);
    assert!(with_group.yaml.contains(CLASH_GROUP_BLOCK_BEGIN));

    // Legacy direct patch removes stale managed proxy-group block.
    let legacy = patch_clash_profile(&with_group.yaml, &["DOMAIN,discord.com,DIRECT".to_owned()])
        .expect("legacy patch removes group");
    assert!(!legacy.yaml.contains(CLASH_GROUP_BLOCK_BEGIN));
    assert!(legacy.yaml.contains("DOMAIN,discord.com,DIRECT"));

    // Empty formatted rules must not insert or keep 🛡️ AdaptiveDPI group.
    let empty_selected =
        patch_clash_profile_with_fallback(&with_group.yaml, &rules, &[ClashServiceGroup::Youtube])
            .expect("patch with empty matching rules");
    assert!(!empty_selected.has_adaptive_group);
    assert!(!empty_selected.yaml.contains(CLASH_GROUP_BLOCK_BEGIN));
    assert_eq!(empty_selected.target, "DIRECT");
}

#[test]
fn validate_rules_rejects_line_separators_and_inline_proxies_extract() {
    for bad in [
        "DOMAIN,a.com\u{2028}b,DIRECT",
        "DOMAIN,a.com\u{0085}b,DIRECT",
    ] {
        assert!(matches!(
            patch_clash_profile("rules:\n", &[bad.to_owned()]),
            Err(ClashPatchError::InvalidRule(_))
        ));
    }

    let inline = format!(
        "proxy-groups:\n  {CLASH_GROUP_BLOCK_BEGIN}\n  - name: '{CLASH_ADAPTIVE_GROUP_NAME}'\n    type: fallback\n    proxies: [DIRECT, 'MyFallback']\n  {CLASH_GROUP_BLOCK_END}\nrules:\n  - MATCH,MyFallback\n"
    );
    let status = inspect_clash_profile(&inline).expect("inspect inline proxies");
    assert!(status.has_adaptive_group);
    assert_eq!(status.fallback_group.as_deref(), Some("MyFallback"));

    let bad_first = format!(
        "proxy-groups:\n  {CLASH_GROUP_BLOCK_BEGIN}\n  - name: '{CLASH_ADAPTIVE_GROUP_NAME}'\n    type: fallback\n    proxies:\n      - *bad_alias\n      - 'GoodFallback'\n  {CLASH_GROUP_BLOCK_END}\nrules:\n  - MATCH,GoodFallback\n"
    );
    let status2 = inspect_clash_profile(&bad_first).expect("inspect skips bad scalar");
    assert_eq!(status2.fallback_group.as_deref(), Some("GoodFallback"));
}

#[test]
fn inline_comments_and_apostrophes_in_flow_mappings_and_fallback() {
    // a) multiline flow-mapping with # comment and no apostrophe
    let multiline_comment = "\
proxy-groups:
  - { name: Bob Proxy # main
    # full-line comment inside flow mapping
    , type: select, proxies: [Node1] }
rules:
  - MATCH,DIRECT
";
    assert_eq!(
        detect_fallback_group(multiline_comment).as_deref(),
        Some("Bob Proxy")
    );

    // b) single-line flow-mapping with apostrophe in plain scalar and trailing comment
    let trailing_comment = "\
proxy-groups:
  - { name: Bob's Proxy, type: select } # trailing
rules:
  - MATCH,DIRECT
";
    assert_eq!(
        detect_fallback_group(trailing_comment).as_deref(),
        Some("Bob's Proxy")
    );

    // c) proxies flow list with apostrophe in plain scalar and trailing comment
    let managed_fallback = format!(
        "proxy-groups:\n  {CLASH_GROUP_BLOCK_BEGIN}\n  - name: '{CLASH_ADAPTIVE_GROUP_NAME}'\n    type: fallback\n    proxies: [DIRECT, Bob's] # comment\n  {CLASH_GROUP_BLOCK_END}\nrules:\n  - MATCH,DIRECT\n"
    );
    let status =
        inspect_clash_profile(&managed_fallback).expect("inspect fallback with apostrophe");
    assert!(status.has_adaptive_group);
    assert_eq!(status.fallback_group.as_deref(), Some("Bob's"));

    // d) unmanaged AdaptiveDPI group inside multiline flow-mapping with # comment must be rejected
    let dup_flow = format!(
        "proxy-groups:\n  - {{ name: {CLASH_ADAPTIVE_GROUP_NAME} # unmanaged\n    # inside\n    , type: select, proxies: [Proxy] }}\n  - name: Proxy\n    type: select\nrules:\n  - MATCH,Proxy\n"
    );
    let rules = vec![allow_rule("discord.com", &[])];
    let err = patch_clash_profile_with_fallback(&dup_flow, &rules, &[ClashServiceGroup::Discord])
        .expect_err("duplicate unmanaged adaptive group in multiline flow mapping must fail");
    assert!(matches!(err, ClashPatchError::MalformedMarkers(_)));
}
