import XCTest
@testable import AdaptiveCore
@testable import FlowLab

final class DeadlineTests: XCTestCase {
    private let ms: UInt64 = 1_000_000

    private func established() -> FlowDeadline {
        let flow = FlowDeadline(connectMS: 30, idleMS: 50, now: 0)
        for endpoint in FlowDeadline.Endpoint.allCases {
            XCTAssertNil(flow.check(.ready(endpoint), now: 10 * ms))
        }
        return flow
    }

    func testPartialConnectCannotExtendDeadline() {
        let flow = FlowDeadline(connectMS: 30, idleMS: 50, now: 0)
        XCTAssertNil(flow.check(.lost(.echo), now: 0))
        XCTAssertNil(flow.check(.ready(.client), now: 25 * ms))
        XCTAssertNil(flow.check(.progress, now: 29 * ms))
        XCTAssertEqual(flow.check(.ready(.echo), now: 30 * ms), .connectTimeout)
        XCTAssertEqual(flow.check(.failed, now: 31 * ms), .connectTimeout)
    }

    func testOnlyProgressExtendsIdleDeadline() {
        let flow = established()
        XCTAssertNil(flow.check(.progress, now: 59 * ms))
        XCTAssertNil(flow.check(.ready(.echo), now: 95 * ms))
        XCTAssertNil(flow.check(now: 109 * ms - 1))
        XCTAssertEqual(flow.check(.progress, now: 109 * ms), .idleTimeout)
    }

    func testLostPathIsTerminalForOldFlowOnly() {
        let old = established()
        XCTAssertEqual(old.check(.lost(.outbound), now: 12 * ms), .pathLost)
        XCTAssertEqual(old.check(.ready(.outbound), now: 13 * ms), .pathLost)
        XCTAssertEqual(old.check(.progress, now: 14 * ms), .pathLost)
        XCTAssertNil(established().check(.progress, now: 14 * ms))
    }

    func testFailureAndCancellationAreDistinct() {
        XCTAssertEqual(established().check(.failed, now: 20 * ms), .connectionFailed)
        XCTAssertEqual(established().check(.cancelled, now: 20 * ms), .cancelled)
    }
}
