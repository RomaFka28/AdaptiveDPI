# Selection export (design)

Status: proposed, not implemented. `status.selection.domains` stays the bounded
interactive view; acceptance needs a complete, paginated export.

## Command

`adpi domains list --selection [--offset N] [--limit N] [--json]`

- `DomainCommand::ListSelection { offset: u32, limit: u32 }` in `adpi-ipc`
  proto; the existing `DomainCommand::List` keeps its wire shape.
- `PROTOCOL_VERSION` stays 2: an old server rejects the new shape with
  `invalid_request`, it does not drop the connection.
- `limit` defaults to 64 and is validated in `Request::try_from`
  (`1..=64`), like `log-tail`.

## Response

`{selection, offset, limit, total, returned, next_offset, auto_switch,
pipeline, config_version, rules{configured,exact,suffix,ipv4,applied,skipped},
entries[], unavailable[]}`.

One entry = one `(domain, ipv4)` identity: every configured allow rule with
`configured: true`, every observed `RuleKey` with `observed: true`, merged by
domain and sorted. Entry fields reuse the `status.selection.domains[]` names
(active_strategy, switches, last_switch_reason, probe_attempts,
probe_budget_remaining, quarantined, last_probe_outcome, would_switch,
strategies[{strategy, attempts, successes, success_ppm, ttfb_micros}]) via one
shared renderer.

## Paging

- Page byte budget 16 KiB with the same per-row estimate as `SelectionView`;
  at least one row per page so paging always advances.
- `next_offset = offset + returned` while rows remain, else null.
- Offset paging over a live map can shift rows between pages; the consumer
  deduplicates by `(domain, ipv4)` and repeats a pass when `total` or
  `config_version` changes. A cursor is future work.

## Data

Available today: RuleKey, DomainState (active, switches, reason, probe stats,
quarantine, would_switch), StrategyScore attempts/successes, auto_switch,
rule counts, pipeline, config version.

Missing: per-domain packets/bytes (new packet-path counters), switch and
verdict history (only the last value is kept), last probe time, strategies
beyond 8 per domain (truncated in core before publication), wildcard/CIDR to
observed host binding, and rules without traffic (configured but no state).
In production attempts/successes move only with `auto_switch`.

## Acceptance test

`selection_export_returns_every_rule_domain_across_pages` with 31 rules and a
`limit` of 7: every page fits `MAX_FRAME_SIZE`, offsets strictly grow,
`(domain, ipv4)` is unique across pages, the union has all 31 domains with
`observed` and non-zero strategy counters.

## Files

`adpi-ipc/src/proto.rs` (variant, limit, validation), `adpi-cli/src/commands.rs`
(parse, request, render, help), `adpi-service/src/app.rs` (export, merge, page,
unbounded report + bounded presentation), `adpi-core/src/selection.rs` (only if
the strategy cap moves to presentation). Tests: protocol round-trip, dispatch,
authorization read-only lists, integration pages, CLI parse/render.