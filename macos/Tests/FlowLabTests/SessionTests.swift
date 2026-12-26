import XCTest
@testable import AdaptiveCore
@testable import FlowLab

final class SessionTests: XCTestCase {
    @MainActor
    func testConnectionLossBlocksNewWorkUntilPathReturns() async throws {
        let policy = try RustPolicy()
        try policy.reload(base: RustPolicy.fixture)
        let session = FlowSession(policy: policy)
        XCTAssertNil(session.pathChanged(available: true))
        let old = try session.admit()
        XCTAssertEqual(old.deadline.check(.pathUnavailable), .pathLost)
        XCTAssertTrue(session.finish(old, pathLost: true) {
            XCTAssertFalse(session.available)
            XCTAssertEqual(policy.activeFlows, 1)
        })
        XCTAssertThrowsError(try session.admit())
        XCTAssertEqual(policy.activeFlows, 0)
        XCTAssertNil(session.pathChanged(available: true))
        let replacement = try session.admit()
        XCTAssertFalse(session.finish(old, pathLost: true) { XCTFail("late loss") })
        XCTAssertTrue(session.available)
        XCTAssertTrue(session.current === replacement)
        XCTAssertTrue(session.finish(replacement) {})
        XCTAssertEqual(policy.activeFlows, 0)
    }

    @MainActor
    func testOneFreeSlotSurvivesLossAndLateCallbacks() async throws {
        let policy = try RustPolicy()
        try policy.reload(base: RustPolicy.fixture)
        let session = FlowSession(policy: policy)
        let held = try (0..<63).map { _ in try policy.reserveFixture() }
        defer { withExtendedLifetime(held) {} }

        XCTAssertThrowsError(try session.admit())
        XCTAssertEqual(policy.activeFlows, 63)
        XCTAssertNil(session.pathChanged(available: true))
        let old = try session.admit()
        XCTAssertEqual(policy.activeFlows, 64)
        XCTAssertThrowsError(try policy.reserveFixture())
        XCTAssertNil(old.deadline.check(.ready(.outbound)))
        XCTAssertEqual(old.deadline.check(.lost(.outbound)), .pathLost)
        XCTAssertTrue(session.pathChanged(available: false) === old)
        var cancelled = 0
        XCTAssertTrue(session.finish(old) {
            cancelled += 1
            XCTAssertNil(session.current)
            XCTAssertEqual(policy.activeFlows, 64)
            XCTAssertFalse(session.finish(old) { XCTFail("recursive close") })
        })
        XCTAssertEqual(cancelled, 1)
        XCTAssertEqual(policy.activeFlows, 63)
        XCTAssertThrowsError(try session.admit())
        XCTAssertNil(session.pathChanged(available: true))
        let new = try session.admit()
        XCTAssertEqual(old.generation, new.generation)
        XCTAssertFalse(session.finish(old) { XCTFail("stale callback") })
        XCTAssertTrue(session.current === new)
        XCTAssertEqual(policy.activeFlows, 64)
        XCTAssertThrowsError(try policy.reserveFixture())
        XCTAssertTrue(session.finish(new) {})
        XCTAssertEqual(policy.activeFlows, 63)
    }

    @MainActor
    func testReloadWhileOfflineRechecksAdmission() async throws {
        let policy = try RustPolicy()
        try policy.reload(base: RustPolicy.fixture)
        let session = FlowSession(policy: policy)
        XCTAssertNil(session.pathChanged(available: true))
        let old = try session.admit()
        XCTAssertTrue(session.pathChanged(available: false) === old)
        XCTAssertEqual(old.deadline.check(.pathUnavailable), .pathLost)
        XCTAssertTrue(session.finish(old) {})
        XCTAssertNil(session.pathChanged(available: false))
        try policy.reload(base: "version=1")
        XCTAssertNil(session.pathChanged(available: true))
        XCTAssertThrowsError(try session.admit())
        XCTAssertEqual(policy.activeFlows, 0)
        try policy.reload(base: RustPolicy.fixture)
        let new = try session.admit()
        XCTAssertEqual(old.generation, 2)
        XCTAssertEqual(new.generation, 4)
        XCTAssertNil(new.deadline.check(.progress))
        XCTAssertEqual(old.deadline.check(.progress), .pathLost)
        XCTAssertTrue(session.finish(new) {})
        XCTAssertEqual(policy.activeFlows, 0)
    }

    @MainActor
    func testRepeatedCloseAndRecoveryNeverAccumulateLeases() async throws {
        let policy = try RustPolicy()
        try policy.reload(base: RustPolicy.fixture)
        let session = FlowSession(policy: policy)
        for index in 0..<256 {
            XCTAssertNil(session.pathChanged(available: true))
            let run = try session.admit()
            XCTAssertNil(session.pathChanged(available: true))
            XCTAssertThrowsError(try session.admit())
            XCTAssertEqual(policy.activeFlows, 1)
            if index.isMultiple(of: 2) {
                XCTAssertTrue(session.pathChanged(available: false) === run)
                XCTAssertEqual(run.deadline.check(.pathUnavailable), .pathLost)
            }
            XCTAssertTrue(session.finish(run) {})
            XCTAssertFalse(session.finish(run) { XCTFail("double release") })
            XCTAssertEqual(policy.activeFlows, 0)
        }
    }
}
