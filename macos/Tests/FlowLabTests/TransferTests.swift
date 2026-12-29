import XCTest
@testable import AdaptiveCore
@testable import FlowLab

final class TransferTests: XCTestCase {
    func testReadTransitions() {
        let data = Data([0, 255])
        XCTAssertEqual(Transfer.next(data, eof: false, failed: false), .forward(data, final: false))
        XCTAssertEqual(Transfer.next(data, eof: true, failed: false), .forward(data, final: true))
        XCTAssertEqual(Transfer.next(nil, eof: true, failed: false), .forward(Data(), final: true))
        XCTAssertEqual(Transfer.next(nil, eof: false, failed: false), .fail)
        XCTAssertEqual(Transfer.next(data, eof: true, failed: true), .fail)
    }
}

final class AccountingTests: XCTestCase {
    func testClientEOFMayPrecedeFinalWriteCallback() {
        let run = Accounting(expected: 5)
        XCTAssertEqual(run.record(.sent, bytes: 5, final: true), .pending)
        XCTAssertEqual(run.record(.echo, bytes: 5, final: true), .pending)
        XCTAssertEqual(run.record(.upstream, bytes: 5, final: true), .pending)
        XCTAssertEqual(run.record(.downstream, bytes: 3, final: false), .pending)
        XCTAssertEqual(run.record(.verified, bytes: 5, final: true), .pending)
        XCTAssertEqual(run.record(.downstream, bytes: 2, final: true), .complete)
        XCTAssertEqual(run.record(.downstream, bytes: 0, final: true), .invalid)
    }

    func testInvalidWritesCannotComplete() {
        for count in [-1, 4, 6, Int.max] {
            let run = Accounting(expected: 5)
            XCTAssertEqual(run.record(.sent, bytes: 5, final: true), .pending)
            XCTAssertEqual(run.record(.echo, bytes: 5, final: true), .pending)
            XCTAssertEqual(run.record(.upstream, bytes: count, final: true), .invalid)
            XCTAssertEqual(run.record(.upstream, bytes: 5, final: true), .invalid)
        }
    }

    func testEchoMayCloseBeforeRelayAndClientFinish() {
        let run = Accounting(expected: 5)
        XCTAssertEqual(run.record(.echo, bytes: 5, final: false), .pending)
        XCTAssertFalse(run.isClosing(.echo))
        run.receivedEOF(.echo)
        XCTAssertTrue(run.isClosing(.echo))
        XCTAssertEqual(run.record(.echo, bytes: 0, final: true), .pending)
        XCTAssertFalse(run.isClosing(.inbound))
        XCTAssertFalse(run.isClosing(.outbound))
        run.receivedEOF(.upstream)
        XCTAssertTrue(run.isClosing(.inbound))
        XCTAssertFalse(run.isClosing(.outbound))
        XCTAssertEqual(run.record(.upstream, bytes: 5, final: true), .pending)
        XCTAssertTrue(run.isClosing(.outbound))
        run.receivedEOF(.downstream)
        XCTAssertEqual(run.record(.downstream, bytes: 5, final: true), .pending)
        XCTAssertFalse(run.isClosing(.client))
        XCTAssertEqual(run.record(.sent, bytes: 5, final: true), .pending)
        XCTAssertTrue(run.isClosing(.client))
        XCTAssertEqual(run.record(.verified, bytes: 5, final: true), .complete)
    }

    func testHalfCloseCannotMaskTruncation() {
        let run = Accounting(expected: 5)
        XCTAssertEqual(run.record(.upstream, bytes: 5, final: true), .pending)
        XCTAssertTrue(run.isClosing(.outbound))
        XCTAssertEqual(run.record(.downstream, bytes: 4, final: true), .invalid)
        XCTAssertEqual(run.record(.verified, bytes: 5, final: true), .invalid)
    }

    func testEmptyFinalWrite() {
        let run = Accounting(expected: 5)
        XCTAssertEqual(run.record(.sent, bytes: 5, final: true), .pending)
        XCTAssertEqual(run.record(.echo, bytes: 5, final: true), .pending)
        XCTAssertEqual(run.record(.upstream, bytes: 5, final: false), .pending)
        XCTAssertEqual(run.record(.upstream, bytes: 0, final: true), .pending)
        XCTAssertEqual(run.record(.downstream, bytes: 5, final: true), .pending)
        XCTAssertEqual(run.record(.verified, bytes: 5, final: true), .complete)
    }
}
