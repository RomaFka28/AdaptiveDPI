//! Unit tests for the pure Clash Verge `.yaml` direct-rules patcher.

use adpi_config::clash_verge::{
    collect_direct_rules, inspect_clash_profile, patch_clash_profile, restore_clash_profile,
    ClashPatchError, CLASH_BLOCK_BEGIN, CLASH_BLOCK_END,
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
