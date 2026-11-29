//! Contract tests for the Event Log writer. Only the fake sink is exercised;
//! no source is registered in the registry and no Event Log handle is opened.

#![cfg(windows)]

use std::time::{Duration, UNIX_EPOCH};

use adpi_win::eventlog::{
    format_utc, format_utc_ms, log_ipc_failure, log_startup_failure, EventLevel, EventLogSink,
    MemoryEventLog, EVENT_SOURCE, IPC_ERROR_EVENT_ID, SERVICE_ERROR_EVENT_ID,
    SERVICE_STARTED_EVENT_ID,
};

#[test]
fn source_is_adaptivedpi() {
    assert_eq!(EVENT_SOURCE, "AdaptiveDPI");
}

#[test]
fn utc_format_is_stable_and_zoned() {
    assert_eq!(format_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
    assert_eq!(
        format_utc(UNIX_EPOCH + Duration::from_secs(1_795_947_825)),
        "2026-11-29T10:23:45.000Z"
    );
    assert_eq!(
        format_utc(UNIX_EPOCH + Duration::from_secs(1_795_910_400)),
        "2026-11-29T00:00:00.000Z"
    );
    assert_eq!(format_utc_ms(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
}

#[test]
fn memory_sink_records_level_id_message_and_utc_timestamp() {
    let mut log = MemoryEventLog::default();

    log.write(
        EventLevel::Information,
        SERVICE_STARTED_EVENT_ID,
        "service started",
    )
    .expect("fake sink never fails");

    let record = &log.records()[0];
    assert_eq!(record.level, EventLevel::Information);
    assert_eq!(record.source, EVENT_SOURCE);
    assert_eq!(record.event_id, SERVICE_STARTED_EVENT_ID);
    assert_eq!(record.message, "service started");
    assert_eq!(record.utc.len(), 24);
    assert!(record.utc.ends_with('Z'));
    assert!(record.utc.contains('T'));
}

#[test]
fn memory_sink_keeps_records_in_order() {
    let mut log = MemoryEventLog::default();
    log.write(EventLevel::Information, 1000, "started").unwrap();
    log.write(EventLevel::Warning, 1002, "paused").unwrap();
    log.write(EventLevel::Error, 1003, "failed").unwrap();

    let ids: Vec<u32> = log.records().iter().map(|record| record.event_id).collect();
    assert_eq!(ids, vec![1000, 1002, 1003]);
    assert_eq!(log.records()[2].level, EventLevel::Error);
}

#[test]
fn startup_and_ipc_failures_use_the_existing_event_ids() {
    let mut log = MemoryEventLog::default();

    log_startup_failure(&mut log, "startup failed: owner SID is missing").unwrap();
    log_ipc_failure(&mut log, "IPC server stopped: read timed out").unwrap();

    let records = log.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].event_id, SERVICE_ERROR_EVENT_ID);
    assert_eq!(records[0].level, EventLevel::Error);
    assert!(records[0].message.contains("owner SID"));
    assert_eq!(records[1].event_id, IPC_ERROR_EVENT_ID);
    assert!(records[1].message.contains("read timed out"));
}
