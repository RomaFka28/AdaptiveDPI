# Selection export (design)

Status: implemented. `status.selection.domains` stays the bounded interactive
view; `domains list --selection` is the complete, paginated export.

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
  `config_version` changes. A removal plus an insertion can keep `total` the
  same while the window moves, so a per-page generation/epoch counter is
  future work together with a keyset cursor. The order itself is deterministic
  (sorted by `(domain, ipv4)`).

## Traffic semantics (fixed before wiring)

1. `after_hello` starts at the observed **ServerHello**, not the ClientHello.
   ClientHello, fake/split copies and service segments are not traffic. Packet
   counters use the same boundary (`packets_after_hello`); SYN/SYN-ACK/connect
   RST stay in `TcpAttempt`/`detect.*`.
2. Everything after the ServerHello counts, including the TLS 1.3 encrypted
   handshake (server Certificate, client Finished): this is observability, not
   evidence. `DomainTraffic.client_bytes` is not `client_payload`, and
   Healthy/Throttled keep coming from `ConnEvidence`/ClientPayload. Traffic
   must never be fed into verdicts.
3. The authoritative key is at least `(host, IP, strategy)`.
   `DomainSelection.traffic` is a summary projection for the export; selection
   and verdict code never read traffic. A CIDR/IPv4 rule without SNI gets no
   TLS traffic verdict and no invented host.
4. `is_attributed()` is true only when the flow was classified to an exact
   host+IP **and** a ServerHello was observed; a measured zero (hello seen, no
   post-hello bytes) is different from unattributed. Unattributed carries a
   reason: `no_hello`, `unclassified`, `evicted`, `idle_gap`, `ipv6`,
   `late_event`. A ClientHello alone is not attributed.
5. The 120 s hint TTL is not extended and retransmit inflation is not fixed
   now. Bytes lost after more than 120 s idle are reported as unattributed
   (loss reason), never as a zero. Retransmits may inflate the counters; that is
   documented. Saturating arithmetic is used, and saturation sets an explicit
   flag, not a silent clamp.
6. `SelectionView` stays lean: adding traffic must not reduce the visible
   domains or cause `response_too_large`. Full counters live in the paginated
   export. Test: the export returns all 31 domains while status stays bounded.

Mutation tests required at the wiring step: removing attribution makes a test
red; fake/split copies counted makes it red; pre-hello bytes counted makes it
red; an unattributed zero reported as measured makes it red; traffic changing a
selection candidate makes a property/replay test red. The e2e TlsFailing→switch
test keeps its expected outcomes unchanged.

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