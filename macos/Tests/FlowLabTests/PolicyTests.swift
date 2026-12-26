import XCTest
@testable import AdaptiveCore
@testable import FlowLab

final class PolicyTests: XCTestCase {
    private let rules = """
    version=1
    [[rules]]
    pattern="*.example.org"
    action="allow"
    strategy_candidates=["tls_split"]
    """

    func testRealRustPolicy() throws {
        let policy = try RustPolicy()
        XCTAssertEqual(try policy.reason("127.0.0.1"), .unmatched)
        try policy.reload(base: rules)
        XCTAssertEqual(try policy.reason("Example.org"), .unmatched)
        XCTAssertEqual(try policy.reason("www.example.org"), .unsupported)
        XCTAssertEqual(try policy.reason("bad host"), .invalid)
    }

    func testUserOverrideAndRollback() throws {
        let policy = try RustPolicy()
        try policy.reload(base: rules, user: """
        version=1
        [[rules]]
        pattern="*.EXAMPLE.ORG"
        action="exclude"
        """)
        XCTAssertThrowsError(try policy.reload(base: rules, user: "version=2"))
        XCTAssertThrowsError(try policy.reload(base: "version=1", user: ""))
        XCTAssertThrowsError(try policy.reload(base: String(repeating: " ", count: 2097153)))
        XCTAssertEqual(try policy.reason("a.example.org"), .excluded)
    }

    func testLabGate() throws {
        let policy = try RustPolicy()
        XCTAssertFalse(try policy.permitsFixture())
        try policy.reload(base: RustPolicy.fixture)
        XCTAssertTrue(try policy.permitsFixture())
        XCTAssertEqual(try policy.reason("127.0.0.2"), .unmatched)
        try policy.reload(base: RustPolicy.fixture.replacingOccurrences(of: "direct", with: "tls_split"))
        XCTAssertFalse(try policy.permitsFixture())
    }
}

extension PolicyTests {
    func testIndependentOwnersAndLengthBoundaries() throws {
        let first = try RustPolicy()
        let second = try RustPolicy()
        try first.reload(base: RustPolicy.fixture)
        XCTAssertFalse(try second.permitsFixture())
        XCTAssertThrowsError(try first.reason(""))
        XCTAssertThrowsError(try first.reason(String(repeating: "é", count: 128)))
        XCTAssertThrowsError(try first.reload(base: "version=1\u{0}"))
        XCTAssertTrue(try first.permitsFixture())
    }
}

extension PolicyTests {
    func testDecisionGenerationSurvivesRejectedReload() throws {
        let policy = try RustPolicy()
        let before = try policy.evaluate("127.0.0.1")
        XCTAssertEqual(before.generation, 1)
        XCTAssertEqual(before.reason, .unmatched)
        try policy.reload(base: RustPolicy.fixture)
        XCTAssertThrowsError(try policy.reload(base: "version=2"))
        let after = try policy.evaluate("127.0.0.1")
        XCTAssertEqual(after.generation, 2)
        XCTAssertEqual(after.reason, .direct)
    }
}

extension PolicyTests {
    func testFixtureCapacityAndPinnedGeneration() throws {
        let policy = try RustPolicy()
        for _ in 0..<70 { XCTAssertThrowsError(try policy.reserveFixture()) }
        try policy.reload(base: RustPolicy.fixture)
        var leases = try (0..<64).map { _ in try policy.reserveFixture() }
        XCTAssertThrowsError(try policy.reserveFixture())
        try policy.reload(base: RustPolicy.fixture)
        XCTAssertEqual(leases.first?.generation, 2)
        XCTAssertEqual(leases.first?.connectMS, 3000)
        XCTAssertEqual(leases.first?.idleMS, 30000)
        XCTAssertThrowsError(try policy.reserveFixture())
        leases.removeLast()
        let replacement = try policy.reserveFixture()
        XCTAssertEqual(replacement.generation, 3)
        try withExtendedLifetime((leases, replacement)) {
            XCTAssertThrowsError(try policy.reserveFixture())
        }
    }
}
