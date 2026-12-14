import Foundation

// Delayed service snapshots exercise the real asynchronous button action.
// No controller command, DNS setting or certificate operation is executed.
final class PowerFixture: @unchecked Sendable {
    private let lock = NSLock()
    private var running: Bool
    private var commands: [String] = []
    private var reads = 0
    private var remainingFailures: Int
    let fails: Bool
    init(running: Bool, fails: Bool = false, failuresBeforeSuccess: Int = 0) {
        self.running = running; self.fails = fails; self.remainingFailures = failuresBeforeSuccess
    }
    func setRunning(_ value: Bool) { lock.withLock { running = value } }
    var commandCount: Int { lock.withLock { commands.count } }
    var snapshotCount: Int { lock.withLock { reads } }
    var lastCommand: String? { lock.withLock { commands.last } }
    func execute(_ args: [String]) throws -> Data {
        try lock.withLock {
            if args[0] != "service-info" {
                commands.append(args[0])
                if remainingFailures > 0 {
                    remainingFailures -= 1
                    throw NSError(domain: "PowerFixture", code: 2, userInfo: [NSLocalizedDescriptionKey: "Service en cours de reprise"])
                }
                if fails { throw NSError(domain: "PowerFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "Erreur simulée du service"] ) }
                return Data("{}".utf8)
            }
            reads += 1
            return try JSONSerialization.data(withJSONObject: [
                "installed": true, "owner_matches": true, "version": Bridge.version,
                "status": ["running": running, "phase": running ? "recursive_local_root" : "paused",
                           "message": "État de laboratoire", "queries": 0, "cache_hits": 0, "doh_queries": 0]
            ])
        }
    }
}

final class PreferencesFixture: @unchecked Sendable {
    private let lock = NSLock()
    private var writes = 0
    private var last: Preferences?
    let fails: Bool
    let blocked: Bool
    private let gate = DispatchSemaphore(value: 0)
    init(fails: Bool = false, blocked: Bool = false) { self.fails = fails; self.blocked = blocked }
    var writeCount: Int { lock.withLock { writes } }
    var lastValue: Preferences? { lock.withLock { last } }
    func release() { gate.signal() }
    func configure(_ value: Preferences) throws {
        lock.withLock { writes += 1; last = value }
        if blocked && gate.wait(timeout: .now() + 3) == .timedOut {
            throw NSError(domain: "PreferencesFixture", code: 2, userInfo: [NSLocalizedDescriptionKey: "Bounded configuration gate timed out"])
        }
        if fails { throw NSError(domain: "PreferencesFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "Adresse refusée"]) }
    }
}

final class RouteFixture: @unchecked Sendable {
    private let lock = NSLock()
    private var commands: [[String]] = []
    private var reads = 0
    let resolves: Bool
    let fails: Bool
    init(resolves: Bool = true, fails: Bool = false) { self.resolves = resolves; self.fails = fails }
    var commandCount: Int { lock.withLock { commands.count } }
    var lastCommand: [String]? { lock.withLock { commands.last } }
    func execute(_ args: [String]) throws -> Data {
        try lock.withLock {
            if args.first != "route" {
                commands.append(args)
                if fails { throw NSError(domain: "RouteFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "Réglage refusé"]) }
                return Data("{}".utf8)
            }
            reads += 1
            let local = resolves && reads >= 2
            return try JSONSerialization.data(withJSONObject: ["local_default": local, "tailscale_override": false, "default_servers": local ? ["127.0.0.1", "::1"] : ["172.20.10.1"], "message": "Laboratory route"])
        }
    }
}

// Only injected replies are used. A bounded gate simulates a late result while
// the main actor receives another service snapshot or a newer explicit test.
final class ConnectionFixture: @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0
    private var clocks = 0
    let reply: ProbeResult
    let blocked: Bool
    let failure: Bool
    let start: Double
    private let gate = DispatchSemaphore(value: 0)
    init(_ reply: ProbeResult, blocked: Bool = false, failure: Bool = false, start: Double = 1_798_810_000) {
        self.reply = reply; self.blocked = blocked; self.failure = failure; self.start = start
    }
    var queryCount: Int { lock.withLock { calls } }
    func release() { gate.signal() }
    func query(_ name: String) throws -> ProbeResult {
        let index = lock.withLock { calls += 1; return calls }
        if blocked && index == 1 && gate.wait(timeout: .now() + 3) == .timedOut {
            throw NSError(domain: "ConnectionFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "Bounded fixture gate timed out"])
        }
        if failure { throw NSError(domain: "ConnectionFixture", code: 2, userInfo: [NSLocalizedDescriptionKey: "Initial command failed"]) }
        return reply
    }
    func time() -> Double { lock.withLock { defer { clocks += 1 }; return start + Double(clocks) * 2 } }
}

final class SnapshotFixture: @unchecked Sendable {
    private let lock = NSLock()
    private var reads = 0
    private let gate = DispatchSemaphore(value: 0)
    let snapshot: Snapshot
    init(_ preferences: Preferences) { snapshot = Snapshot(preferences: preferences, lan: [], activity: [], filtering: nil) }
    var readCount: Int { lock.withLock { reads } }
    func release() { gate.signal() }
    func inspect() throws -> Snapshot {
        lock.withLock { reads += 1 }
        if gate.wait(timeout: .now() + 3) == .timedOut {
            throw NSError(domain: "SnapshotFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "Bounded snapshot gate timed out"])
        }
        return snapshot
    }
}

@main struct PowerChecks {
    @MainActor static func require(_ condition: Bool, _ message: String) throws {
        if !condition { throw NSError(domain: "PowerChecks", code: 1, userInfo: [NSLocalizedDescriptionKey: message]) }
    }
    static func engineStatus(running: Bool = true, mode: String? = nil, label: String? = nil, yielded: Bool? = nil, health: RecursiveHealth? = nil, controller: UInt32? = nil, generation: UInt64? = nil) -> ResolverStatus {
        var value = ResolverStatus(running: running, phase: running ? "recursive_local_root" : "paused", message: "Laboratory", root: nil, last_refresh_error: nil, queries: 0, cache_hits: 0, doh_queries: 0, certificate_warning: nil)
        value.resolution_mode = mode; value.fallback_label = label; value.network_dns_yielded = yielded; value.health = health
        value.controller_pid = controller; value.engine_generation = generation
        return value
    }
    @MainActor static func connectionModel() -> Model {
        let model = Model(pollingEnabled: false)
        model.installed = true
        model.status = engineStatus(mode: "direct", health: RecursiveHealth(state: "healthy", checked_at: Date().timeIntervalSince1970), controller: 101, generation: 1)
        model.route = DNSRoute(local_default: true, tailscale_override: false, default_servers: ["127.0.0.1", "::1"], message: "Laboratory route")
        return model
    }
    @MainActor static func runTest(_ model: Model, _ fixture: ConnectionFixture, systemUsesApp: Bool = true) {
        model.test(query: { try fixture.query($0) }, systemTest: { systemUsesApp }, clock: { fixture.time() })
    }
    @MainActor static func waitUntil(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while !condition() && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(20)) }
        try require(condition(), "Timed out waiting for the model")
    }
    @MainActor static func main() async throws {
        var tests: [String] = []
        let oldEngine = ServiceInfo(installed: true, owner_matches: true, status: nil, version: Bridge.version, build: "24")
        let currentEngine = ServiceInfo(installed: true, owner_matches: true, status: nil, version: Bridge.version, build: "25")
        let unversionedBuild = ServiceInfo(installed: true, owner_matches: true, status: nil, version: Bridge.version)
        try require(!Bridge.compatible(oldEngine, expectedBuild: "25") && Bridge.compatible(currentEngine, expectedBuild: "25") && !Bridge.compatible(unversionedBuild, expectedBuild: "25"), "A helper from an older build was considered current")
        tests.append("Same-version older or unidentified engine builds require an update")
        let held = DispatchSemaphore(value: 0)
        let routeProbe = SystemRouteProbe()
        let delayedRoute = await routeProbe.run(timeout: .milliseconds(30)) { held.wait(timeout: .now() + 3) == .success }
        let concurrentRoute = await routeProbe.run { fatalError("A second system lookup started while the first was stuck") }
        try require(delayedRoute == nil && concurrentRoute == nil && routeProbe.running, "A timeout claimed an answer or released an occupied system lookup")
        held.signal()
        try await waitUntil { !routeProbe.running }
        let recoveredRoute = await routeProbe.run { false }
        try require(recoveredRoute == false, "A late success replaced a newer system failure")
        tests.append("A stuck macOS system check returns inconclusive, allows no queue and releases its slot on completion")
        let health = Model(pollingEnabled: false)
        health.installed = true
        health.prefs.enabled = true
        health.status = ResolverStatus(running: true, phase: "recursive_local_root", message: "Laboratory", root: nil, last_refresh_error: nil, queries: 0, cache_hits: 0, doh_queries: 0, certificate_warning: nil)
        try require(health.active && health.recursionChecking && !health.connectionDetail.contains("prêt"), "An untested external path was presented as ready")
        health.status?.health = RecursiveHealth(state: "checking")
        try require(health.recursionChecking && health.connectionDetail.contains("autorités DNS"), "Local root readiness claimed public recursion before a fresh external answer")
        health.status?.health = RecursiveHealth(state: "healthy")
        try require(health.checkUnconfirmed && !health.connectionDetail.contains("prêt"), "Undated health claimed public resolution")
        health.status?.health = RecursiveHealth(state: "healthy", checked_at: Date().timeIntervalSince1970)
        try require(!health.recursionChecking && health.connectionDetail.contains("prêt"), "Confirmed public recursion did not become ready")
        tests.append("Local readiness is distinct from fresh external DNS validation")
        health.status?.health = RecursiveHealth(state: "inconclusive")
        try require(health.active && !health.recursionDegraded && health.connectionDetail.contains("contrôle"), "Unavailable monitoring was presented as a DNS outage")
        health.status?.health = RecursiveHealth(state: "partial", checked_at: Date().timeIntervalSince1970)
        try require(health.active && health.recursionPartial && !health.recursionDegraded && !health.connectionDetail.contains("Reconnexion"), "A single failed probe promised a global restart")
        health.status?.health = RecursiveHealth(state: "degraded")
        try require(health.recursionDegraded, "Confirmed failed DNS was hidden")
        try require(health.connectionDetail.contains("Vérification") && !health.connectionDetail.contains("Reconnexion"), "A failed check promised an engine restart before its cause was known")
        // The refusal line was shortened for the menu panel; compare with the exact text, not a word of it.
        let refusalText = L("Ce réseau intercepte le DNS : KORBEN DNS ne peut pas résoudre les noms ici.")
        health.status?.health?.upstream_attempt_reason = "AUTHORITATIVE_DNS_UNREACHABLE"
        try require(health.connectionDetail.contains("ce réseau") && !health.connectionDetail.contains("Reconnexion"), "An unreachable authoritative network was still presented as a local restart in progress")
        for state in ["degraded", "recovering"] {
            health.status?.health = RecursiveHealth(state: state, upstream_attempt_reason: "CHECKING_AUTHORITY_TRANSPORTS", network_failure: "AUTHORITATIVE_DNS_REFUSED")
            try require(health.active && health.authorityAccessFailure == "AUTHORITATIVE_DNS_REFUSED" && health.connectionDetail == refusalText && !health.connectionDetail.contains("Reconnexion"), "A confirmed network refusal was hidden during a recheck or promised a restart")
        }
        for state in ["healthy", "checking", "partial", "offline"] {
            health.status?.health = RecursiveHealth(state: state, network_failure: "AUTHORITATIVE_DNS_REFUSED")
            try require(health.authorityAccessFailure == nil && health.connectionDetail != refusalText, "Stale network evidence hid a fresh health state")
        }
        health.status?.health = RecursiveHealth(state: "degraded", network_failure: "AUTHORITATIVE_DNS_REFUSED")
        health.prefs.enabled = false
        try require(health.authorityAccessFailure == nil && health.connectionDetail != refusalText, "Intentionally paused DNS retained a network refusal alert")
        health.prefs.enabled = true
        tests.append("Confirmed direct DNS refusal is actionable, stable during rechecks and cleared from healthy or paused UI")
        health.status?.health = RecursiveHealth(state: "offline")
        try require(health.active && health.networkUnavailable && !health.recursionDegraded && health.connectionDetail.contains("réseau"), "An absent route was presented as a failed local resolver")
        health.prefs.enabled = false
        try require(!health.recursionDegraded && !health.recursionPartial && !health.networkUnavailable, "Paused DNS retained the old failure alert")
        tests.append("Monitoring delays, partial checks, real DNS failure, offline network and intentional pause have distinct truthful states")
        let probeHeader = ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 42\n;; flags: qr rd ra; QUERY: 1, ANSWER: 0\n"
        let oldProbe = try JSONDecoder().decode(ProbeResult.self, from: JSONSerialization.data(withJSONObject: ["output": probeHeader]))
        try require(oldProbe.outcome == .response("SERVFAIL") && oldProbe.duration_ms == nil, "A legacy textual probe lost its DNS status")
        for code in ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "NOTIMP", "BADCOOKIE"] {
            let outcome = DNSProbeOutcome.read(probeHeader.replacingOccurrences(of: "SERVFAIL", with: code))
            try require(outcome.rcode == code && outcome.engineOK == (code == "NOERROR"), "A DNS response status was lost or mistaken for a successful lookup")
        }
        try require(DNSProbeOutcome.read(";; connection timed out; no servers could be reached") == .timedOut, "A real DiG timeout was not identified")
        try require(DNSProbeOutcome.read("Composant en échec : ;; communications error to 127.0.0.1#53: timed out") == .timedOut, "The engine's wrapped DiG timeout lost its classification")
        for output in ["status: NOERROR", ";status: NOERROR.example.org A", probeHeader.replacingOccurrences(of: "SERVFAIL", with: "NOERRORexample"), ";; ->>HEADER<<- opcode: QUERY, status: NOERROR", ";; communications error to 127.0.0.1#53: connection refused", "Délai maximal du composant dépassé.", String(repeating: "x", count: 16_384) + probeHeader] {
            try require(DNSProbeOutcome.read(output) == .unconfirmed, "A queried name, command failure or oversized output invented a DNS answer or timeout")
        }
        try require(DNSProbeOutcome.response("NXDOMAIN").summary(for: "exemple.invalid").contains("inexistant ou bloqué") && DNSProbeOutcome.response("NXDOMAIN").engineDescription.contains("NXDOMAIN"), "NXDOMAIN was described as a broken engine or an unproven filter block")
        health.prefs.enabled = true
        health.status?.health = RecursiveHealth(state: "healthy", checked_at: 1_000)
        let domainFailure = health.connectionTestSummary(for: "korben.info", outcome: .response("SERVFAIL"), at: 1_015)
        try require(domainFailure.contains("korben.info") && domainFailure.contains("SERVFAIL") && domainFailure.contains("D’autres domaines") && !health.recursionDegraded, "One failed domain concealed independent successful controls or became a global outage")
        for checked in [nil, 900, 1_020] as [Double?] {
            health.status?.health = RecursiveHealth(state: "healthy", checked_at: checked)
            try require(!health.connectionTestSummary(for: "korben.info", outcome: .response("SERVFAIL"), at: 1_015).contains("D’autres domaines"), "Unknown, stale or future control evidence claimed other domains still resolve")
        }
        health.status?.health = RecursiveHealth(state: "degraded", checked_at: 1_010)
        try require(!health.connectionTestSummary(for: "korben.info", outcome: .response("SERVFAIL"), at: 1_015).contains("D’autres domaines"), "A failing global check claimed successful independent controls")
        tests.append("Probe headers distinguish DNS responses, NXDOMAIN, domain SERVFAIL, actual timeouts and unconfirmed command failures without claiming a global outage")
        let failedPass = ProbeResult(output: probeHeader, duration_ms: 43)
        let successfulPass = ProbeResult(output: probeHeader.replacingOccurrences(of: "SERVFAIL", with: "NOERROR"), duration_ms: 0)
        for (first, repeated, expected) in [(failedPass, successfulPass, "NOERROR"), (successfulPass, failedPass, "SERVFAIL")] {
            let passes = ConnectionProbeSamples(first: first, repeated: repeated)
            let check = passes.check(for: "korben.info", systemUsesApp: true)
            try require(check.outcome == .response(expected) && check.engineOK == (expected == "NOERROR"), "The first response hid the current repeated result")
            let summary = health.connectionTestSummary(for: "korben.info", outcome: passes.latestOutcome, at: 1_015)
            try require(summary.contains("SERVFAIL") == (expected == "SERVFAIL") && summary.contains("répond") == (expected == "NOERROR"), "The summary disagrees with the latest DNS response")
            let timings = passes.timings.components(separatedBy: .newlines)
            try require(timings.count == 2 && timings[0].contains(first.outcome.rcode!) && timings[1].contains(repeated.outcome.rcode!) && timings[0].contains("Premier passage") && timings[1].contains("Passage répété"), "Per-query timings hid the first or repeated response status")
            try require(passes.details.contains(first.output) && passes.details.contains(repeated.output) && passes.details.contains("Premier passage") && passes.details.contains("Passage répété"), "Detailed output discarded one of the two DNS responses")
            try require(check.firstMS == first.duration_ms && check.repeatedMS == repeated.duration_ms, "The latest-result change swapped the measured timings")
        }
        let unknownTiming = ConnectionProbeSamples(first: oldProbe, repeated: successfulPass)
        try require(unknownTiming.timings.contains("durée indisponible · SERVFAIL") && unknownTiming.latestOutcome == .response("NOERROR"), "Missing first-query timing hid its error or overrode the confirmed retry")
        var probeCalls = 0
        let repeatedTimeout = try ConnectionProbeSamples.collect {
            probeCalls += 1
            if probeCalls == 1 { return successfulPass }
            throw NSError(domain: "ProbeFixture", code: 9, userInfo: [NSLocalizedDescriptionKey: ";; connection timed out; no servers could be reached"])
        }
        try require(probeCalls == 2 && repeatedTimeout.latestOutcome == .timedOut && !repeatedTimeout.check(for: "korben.info", systemUsesApp: false).engineOK && repeatedTimeout.details.contains(successfulPass.output) && repeatedTimeout.details.contains("connection timed out"), "A repeated timeout discarded the first response or retained its stale success")
        probeCalls = 0
        var initialFailed = false
        do {
            _ = try ConnectionProbeSamples.collect {
                probeCalls += 1
                throw NSError(domain: "ProbeFixture", code: 9, userInfo: [NSLocalizedDescriptionKey: "Initial command failed"])
            }
        } catch { initialFailed = true }
        try require(initialFailed && probeCalls == 1, "An initial command error was swallowed or added an unexpected retry")
        tests.append("The repeated query decides the current status and summary in both fail/succeed orders; both timings, statuses and complete outputs remain visible")
        let legacyStatus = try JSONDecoder().decode(ResolverStatus.self, from: Data("{\"running\":true,\"phase\":\"recursive_local_root\",\"message\":\"Legacy\",\"queries\":0,\"cache_hits\":0,\"doh_queries\":0,\"resolution_mode\":\"direct\"}".utf8))
        try require(legacyStatus.controller_pid == nil && legacyStatus.engine_generation == nil, "Legacy service snapshots stopped decoding or invented resolver identity")
        let legacyTest = connectionModel()
        legacyTest.status = legacyStatus
        let legacyReply = ConnectionFixture(successfulPass)
        runTest(legacyTest, legacyReply)
        try await waitUntil { !legacyTest.busy }
        try require(legacyTest.connectionTestReceipt != nil && !legacyTest.connectionTestApplies && legacyTest.connectionTestNotice?.contains("pas été identifié") == true && legacyTest.testResult?.contains("NOERROR") == true, "A legacy service invented current-path proof or discarded its real reply")
        tests.append("Legacy snapshots decode without identity; their real replies stay dated but never confirm an unidentified current resolver")
        for (reply, okay) in [(successfulPass, true), (failedPass, false)] {
            let model = connectionModel()
            let fixture = ConnectionFixture(reply)
            runTest(model, fixture, systemUsesApp: okay)
            try await waitUntil { !model.busy }
            try require(fixture.queryCount == 2 && model.connectionCheck?.engineOK == okay && model.connectionCheck?.systemUsesApp == okay, "A health control overrode the actual explicit query or system-path result")
            try require(model.connectionTestReceipt?.startedAt == fixture.start && model.connectionTestReceipt?.completedAt == fixture.start + 2 && model.connectionTestApplies && model.connectionTestNotice == nil, "A successful or failed test lost its times or actual resolver identity")
            try require(model.testResult?.contains("Début du test") == true && model.testResult?.contains("Fin du test") == true && model.testResult?.contains("Chemin testé : Résolution directe") == true && model.testResult?.contains(reply.output) == true, "Detailed evidence omitted test times, route or raw response")
            model.status?.health = RecursiveHealth(state: "partial", checked_at: fixture.start + 3)
            model.prefs.activity_until = 100
            try require(model.connectionTestApplies && !model.connectionTestHeading.contains("Ancien"), "A routine health refresh or observation toggle invalidated an unchanged DNS path")
        }
        let thrownTest = connectionModel()
        let thrownReply = ConnectionFixture(successfulPass, failure: true)
        runTest(thrownTest, thrownReply)
        try await waitUntil { !thrownTest.busy }
        try require(thrownReply.queryCount == 1 && thrownTest.connectionCheck == nil && thrownTest.connectionTestReceipt?.completedAt == thrownReply.start + 2 && thrownTest.testResult?.contains("Initial command failed") == true && !thrownTest.connectionTestRunning, "A thrown command failure lost its dated evidence or left a pending test")
        let summary = Data(#"{"format":"korben-dns-summary-v1","native_report":"preserved"}"#.utf8)
        let thrownReport = try JSONSerialization.jsonObject(with: thrownTest.diagnosticWithLastTest(summary)) as! [String: Any]
        let thrownReceipt = thrownReport["last_connection_test"] as! [String: Any]
        try require(thrownReceipt["domain"] == nil && thrownReceipt["outcome"] as? String == "unconfirmed" && thrownReceipt["rcode"] is NSNull, "A failed command's diagnostic leaked a name or invented a DNS response")
        tests.append("Success, SERVFAIL and command failures retain start/end times and raw evidence; global health never invents a successful domain or system-path test")
        let receiptProvider = EncryptedUpstream(label: "Cloudflare", tls_name: "cloudflare-dns.com", addresses: ["1.1.1.1"], port: 853, country: "US", client_subnet: false)
        for mutation in 0..<7 {
            let model = connectionModel()
            let fixture = ConnectionFixture(failedPass)
            runTest(model, fixture)
            try await waitUntil { !model.busy }
            let original = model.testResult
            switch mutation {
            case 0: model.status?.resolution_mode = "encrypted"; model.status?.fallback_label = "Cloudflare"
            case 1: model.status?.controller_pid = 102
            case 2: model.status?.engine_generation = 2
            case 3: model.route = DNSRoute(local_default: false, tailscale_override: true, default_servers: ["100.100.100.100"], message: "Changed route")
            case 4: model.prefs.selectFallback(receiptProvider)
            case 5: model.prefs.filtering.enabled = true
            default: model.status = engineStatus(running: false)
            }
            try require(!model.connectionTestApplies && model.connectionTestHeading.contains("Ancien") && model.connectionTestPreview.contains("a changé") && model.testResult == original && model.connectionCheck?.outcome == .response("SERVFAIL"), "A mode, controller, engine, route, provider, policy or stop change kept an old failure current or erased its evidence")
            if mutation == 0 {
                model.status?.resolution_mode = "direct"; model.status?.fallback_label = nil
                try require(!model.connectionTestApplies, "Returning to a previous path resurrected an already superseded test")
            }
        }
        tests.append("Path changes, controller replacement, same-controller engine restart, route/provider/policy changes and stop make old tests historical while preserving failures; returning to the old path does not revive them")
        let changingTest = connectionModel()
        let previous = ConnectionFixture(failedPass)
        runTest(changingTest, previous)
        try await waitUntil { !changingTest.busy }
        let previousEvidence = changingTest.testResult
        let delayed = ConnectionFixture(successfulPass, blocked: true, start: previous.start + 10)
        runTest(changingTest, delayed)
        try await waitUntil { delayed.queryCount == 1 }
        try require(changingTest.connectionTestRunning && changingTest.busy && changingTest.testResult == previousEvidence && changingTest.connectionTestPreview == L("Vérification en cours…"), "A pending test erased prior evidence or lacked immediate feedback")
        runTest(changingTest, delayed)
        try require(delayed.queryCount == 1, "A duplicate test click started extra queries while busy")
        changingTest.status?.resolution_mode = "encrypted"; changingTest.status?.fallback_label = "Cloudflare"
        changingTest.status?.resolution_mode = "direct"; changingTest.status?.fallback_label = nil
        delayed.release()
        try await waitUntil { !changingTest.busy }
        try require(changingTest.connectionTestReceipt?.contextChangedDuringTest == true && !changingTest.connectionTestApplies && changingTest.connectionTestNotice?.contains("pendant ce test") == true && changingTest.connectionCheck?.engineOK == true && changingTest.testResult?.contains(successfulPass.output) == true && delayed.queryCount == 2, "An in-flight path change falsely confirmed the current resolver or discarded its actual answer")
        tests.append("Pending tests preserve prior evidence and reject duplicate clicks; even a temporary in-flight path change prevents a late answer from proving the current path")
        let superseded = connectionModel()
        let oldLate = ConnectionFixture(failedPass, blocked: true)
        let newer = ConnectionFixture(successfulPass, blocked: true, start: oldLate.start + 20)
        runTest(superseded, oldLate)
        try await waitUntil { oldLate.queryCount == 1 }
        // Another asynchronous action can release the shared busy flag. The
        // explicit-test generation still protects the newer request's owner.
        superseded.busy = false
        runTest(superseded, newer)
        try await waitUntil { newer.queryCount == 1 }
        oldLate.release()
        try await waitUntil { oldLate.queryCount == 2 }
        try await Task.sleep(for: .milliseconds(80))
        try require(superseded.busy && superseded.connectionTestRunning && superseded.testResult == nil && superseded.connectionTestReceipt == nil, "An older late test replaced a newer request or stopped its pending state")
        newer.release()
        try await waitUntil { !superseded.busy }
        try require(superseded.connectionTestReceipt?.startedAt == newer.start && superseded.connectionCheck?.engineOK == true && superseded.connectionTestApplies && !superseded.connectionTestRunning, "The newest explicit test did not own the final dated result")
        tests.append("A superseded asynchronous test cannot replace newer evidence or clear the newer test's pending indicator")
        let exported = connectionModel()
        exported.testName = "my-laptop.private.invalid"
        exported.status?.resolution_mode = "encrypted"; exported.status?.fallback_label = "personal-label"
        exported.prefs.zones = [PrivateZone(suffix: "secret-private-zone", records: [PrivateRecord(host: "private-service", ip: "10.27.28.29")])]
        exported.prefs.filtering.sources = [DNSFilterSource(name: "secret-list", url: "https://private.invalid/subscription-secret")]
        let exportedFixture = ConnectionFixture(failedPass)
        runTest(exported, exportedFixture)
        try await waitUntil { !exported.busy }
        exported.status?.engine_generation = 2
        let exportedData = try exported.diagnosticWithLastTest(summary)
        let exportedObject = try JSONSerialization.jsonObject(with: exportedData) as! [String: Any]
        let last = exportedObject["last_connection_test"] as! [String: Any]
        let expectedKeys: Set<String> = ["started_at", "completed_at", "outcome", "rcode", "controller_pid", "engine_generation", "resolution_mode", "context_changed_during_test", "superseded", "applies_to_current_path"]
        let exportedText = String(data: exportedData, encoding: .utf8)!
        try require(Set(last.keys) == expectedKeys && exportedObject["native_report"] as? String == "preserved" && last["controller_pid"] as? Int == 101 && last["engine_generation"] as? Int == 1 && last["superseded"] as? Bool == true && last["applies_to_current_path"] as? Bool == false && last["rcode"] as? String == "SERVFAIL", "Export lost the original report or misattributed an old response to the new engine")
        try require(last["resolution_mode"] as? String == "encrypted" && !["my-laptop", "personal-label", "secret-private-zone", "private-service", "10.27.28.29", "private.invalid", "subscription-secret"].contains(where: exportedText.contains), "The last-test export includes a name, label or private preferences")
        let noReceipt = connectionModel()
        let unchanged = try JSONSerialization.jsonObject(with: noReceipt.diagnosticWithLastTest(summary)) as! NSDictionary
        try require(unchanged == (try JSONSerialization.jsonObject(with: summary) as! NSDictionary), "A diagnostic without a test invented evidence or changed the report")
        for invalid in ["not-json", "[]", "null", #"{"errors":"raw log"}"#, #"{"format":"korben-dns-summary-v1","last_connection_test":{"domain":"private.invalid"}}"#] {
            var rejected = false
            do { _ = try exported.diagnosticWithLastTest(Data(invalid.utf8)) } catch { rejected = true }
            try require(rejected, "An invalid CLI report was silently replaced by a misleading last-test report")
        }
        tests.append("Diagnostic export adds only bounded last-test evidence, preserves native fields, retains the tested engine identity after restart, excludes private preferences and rejects malformed native reports")
        let routing = Model(pollingEnabled: false)
        routing.installed = true
        routing.status = ResolverStatus(running: true, phase: "recursive_local_root", message: "Laboratory", root: nil, last_refresh_error: nil, queries: 0, cache_hits: 0, doh_queries: 0, certificate_warning: nil)
        try require(!routing.routeNeedsRepair && routing.routeNotice.contains("Vérification"), "Unknown DNS was reported as an external resolver")
        routing.route = DNSRoute(local_default: false, tailscale_override: false, default_servers: [], message: "")
        try require(!routing.routeNeedsRepair && routing.routeNotice.contains("n’annonce pas"), "An empty route became an external DNS warning")
        routing.route = DNSRoute(local_default: false, tailscale_override: true, default_servers: ["100.100.100.100"], message: "")
        try require(!routing.routeNeedsRepair && routing.routeNotice.contains("100.100.100.100") && routing.routeNotice.contains("Tailscale"), "VPN routing was hidden or repair promised to override it")
        routing.route = DNSRoute(local_default: false, tailscale_override: false, default_servers: ["127.0.0.1", "172.20.10.1"], message: "")
        try require(routing.routeNeedsRepair && routing.routeNotice.contains("172.20.10.1") && !routing.routeNotice.contains("127.0.0.1"), "The actual external DNS address is not displayed")
        tests.append("Unknown, empty, VPN and mixed DNS routes have distinct truthful messages")
        let repair = RouteFixture()
        routing.repairSystemDNS(execute: { try repair.execute($0) })
        try require(routing.busy && routing.repairingDNS && routing.powerAction == nil, "Repair has no immediate feedback or toggled power")
        routing.repairSystemDNS(execute: { try repair.execute($0) })
        try await waitUntil { !routing.busy }
        try require(repair.commandCount == 1 && repair.lastCommand == ["start", "--system"] && routing.route?.local_default == true && routing.active && routing.error == nil, "Repair duplicated commands, stopped DNS or reported success before the local route")
        tests.append("Repair is idempotent, shows pending immediately and waits for confirmed localhost routing")
        routing.route = DNSRoute(local_default: false, tailscale_override: false, default_servers: ["172.20.10.1"], message: "")
        let stuck = RouteFixture(resolves: false)
        routing.repairSystemDNS(execute: { try stuck.execute($0) }, confirmationTimeout: .milliseconds(350))
        try await waitUntil { !routing.busy }
        try require(routing.active && routing.routeNeedsRepair && routing.error != nil && !routing.repairingDNS, "Failed route confirmation hid the external DNS or left a stuck spinner")
        let rejectedRoute = RouteFixture(fails: true)
        routing.repairSystemDNS(execute: { try rejectedRoute.execute($0) })
        try await waitUntil { !routing.busy }
        try require(routing.active && routing.route == nil && routing.error == "Réglage refusé" && !routing.repairingDNS, "Repair failure kept a stale route or changed the running service")
        tests.append("Route repair timeout and rejection preserve the engine and report failure without stale success")
        // The menu claims who resolves names only when the engine really decides it.
        let who = Model(pollingEnabled: false)
        who.installed = true; who.prefs.enabled = true
        // macOS sends its DNS to the engine: the claims below describe a path that is real.
        let localRoute = DNSRoute(local_default: true, tailscale_override: false, default_servers: ["127.0.0.1", "::1"], message: "")
        who.route = localRoute
        let healthy = RecursiveHealth(state: "healthy", checked_at: Date().timeIntervalSince1970)
        let carrierText = L("Votre opérateur impose son DNS. Filtrage et DNSSEC local en pause, reprise automatique.")
        let carrierNeutralText = L("Le Mac utilise le DNS du réseau en attendant une résolution directe validée.")
        for mode in [nil, "", "direct"] as [String?] {
            who.status = engineStatus(mode: mode, health: healthy)
            try require(who.resolutionKind == .sovereign && who.badgeKind == .sovereign && who.menuBarSymbol == "checkmark.shield.fill", "A direct engine was not shown as sovereign (mode \(mode ?? "absent"))")
        }
        who.status = engineStatus(mode: "encrypted", label: "Quad9", health: healthy)
        try require(who.resolutionKind == .delegated("Quad9") && who.badgeKind == .delegated("Quad9") && who.menuBarSymbol == "lock.shield" && who.connectionDetail.contains("Quad9"), "An encrypted fallback was not named")
        who.prefs.encrypted_fallback = EncryptedUpstream(label: "Cloudflare", tls_name: "cloudflare-dns.com", addresses: ["1.1.1.1"], port: 853, country: "US", client_subnet: false)
        who.status = engineStatus(mode: "network", yielded: true, health: RecursiveHealth(state: "degraded"))
        who.status?.fallback_state = "retry_wait"
        who.status?.fallback_retry_after_seconds = 10
        try require(who.fallbackNeedsAttention && who.connectionDetail.contains("Cloudflare") && who.connectionDetail.contains("10 s") && who.resolutionKind == .carrier && who.badgeKind == .carrier, "A selected fallback's retry hid its name, delay or actual network DNS route")
        who.status?.fallback_state = "transition_failed"
        try require(who.fallbackNeedsAttention && who.connectionDetail.contains("n’a pas abouti") && !who.connectionDetail.contains("certificat"), "An unconfirmed switch was hidden or invented a TLS certificate failure")
        who.status = engineStatus(mode: "direct", health: healthy)
        who.status?.fallback_state = "standby"
        try require(!who.fallbackNeedsAttention && who.fallbackNotice?.contains("Cloudflare") == true && who.resolutionKind == .sovereign && !who.connectionDetail.contains("Cloudflare"), "A saved fallback was presented as the effective resolution path")
        for state in ["healthy", "partial", "offline", "degraded", "recovering", "inconclusive"] {
            who.status = engineStatus(mode: "direct", health: RecursiveHealth(state: state))
            let truthful = who.connectionDetail
            who.status?.fallback_state = "waiting_direct_probe"
            try require(who.fallbackNotice == nil && who.connectionDetail == truthful, "An old fallback waiting state masked the current health state \(state)")
        }
        who.status = engineStatus(mode: "direct", health: RecursiveHealth(state: "checking"))
        who.status?.fallback_state = "waiting_direct_probe"
        try require(who.fallbackNotice?.contains("Cloudflare") == true && who.connectionDetail.contains("Cloudflare"), "A real initial direct-path check lost the selected fallback explanation")
        tests.append("A fallback's waiting notice appears only during an actual check and never masks a newer healthy, partial, offline or failed state")
        who.status = engineStatus(mode: "encrypted", label: "Quad9", health: healthy)
        who.status?.fallback_state = "active"
        try require(who.connectionDetail.contains("Quad9") && !who.connectionDetail.contains("Cloudflare") && !who.connectionDetail.contains("détourne"), "A newly selected provider replaced the confirmed provider label or invented interception")
        who.status?.fallback_state = "unknown_future_state"
        try require(who.fallbackNotice == nil && !who.fallbackNeedsAttention, "An unknown fallback state invented an attempt or failure")
        who.prefs.encrypted_fallback_always = true
        who.status = engineStatus(mode: "direct", health: healthy)
        who.status?.fallback_state = "requested"
        try require(who.chosenDNSPending && who.connectionDetail.contains("Cloudflare") && who.connectionDetail.contains("pas encore confirmé") && who.resolutionKind == .sovereign && who.badgeKind == .sovereign, "A requested encrypted DNS was claimed effective before the service applied it")
        who.status?.fallback_state = "retry_wait"
        who.status?.fallback_retry_after_seconds = 60
        try require(!who.chosenDNSPending && who.fallbackNeedsAttention && who.connectionDetail.contains("60 s") && who.connectionDetail.contains("mode direct reste") && who.resolutionKind == .sovereign, "A failed explicit encrypted DNS hid its retry or the direct mode retained meanwhile")
        who.status?.fallback_state = "transition_failed"
        try require(who.connectionDetail.contains("n’a pas abouti") && who.connectionDetail.contains("mode direct reste"), "An unconfirmed manual switch claimed the encrypted DNS or hid retained direct mode")
        who.status?.fallback_state = "active"
        try require(who.fallbackNotice == nil, "An active fallback flag without encrypted mode claimed an encrypted connection")
        who.status = engineStatus(mode: "encrypted", label: "Quad9", health: healthy)
        who.status?.fallback_state = "active"
        try require(who.fallbackNotice?.contains("Quad9") == true && who.fallbackNotice?.contains("Cloudflare") == false && who.connectionDetail.contains("Quad9") && who.badgeKind == .delegated("Quad9"), "The chosen provider replaced the actual provider during a manual switch")
        who.status = engineStatus(mode: "encrypted", label: "Cloudflare", health: RecursiveHealth(state: "checking"))
        who.status?.fallback_state = "forced_checking"
        try require(who.chosenDNSPending && who.connectionDetail.contains("Vérification de la réponse") && who.fallbackNotice?.contains("actuellement utilisé") == false, "A configured forward was presented as a verified encrypted resolver")
        who.status?.fallback_state = "active"
        try require(who.fallbackNotice == nil, "An active flag reused unverified health as confirmation")
        who.status?.fallback_state = "requested"
        who.prefs.enabled = false
        try require(!who.chosenDNSPending && who.fallbackNotice == nil, "Paused DNS retained a manual connection request")
        who.prefs.enabled = true
        who.prefs.encrypted_fallback_always = false
        who.status?.fallback_state = "requested"
        try require(!who.chosenDNSPending && who.fallbackNotice == nil, "Automatic mode invented a manual DNS request")
        tests.append("Explicit encrypted DNS reports pending and bounded retry separately from the actual route; failed trials keep their direct-mode explanation")
        who.status?.fallback_state = "retry_wait"
        who.prefs.enabled = false
        try require(who.fallbackNotice == nil && !who.fallbackNeedsAttention, "Paused DNS retained a stale fallback retry")
        who.prefs.enabled = true
        who.prefs.encrypted_fallback = nil
        tests.append("The selected fallback, its retry and the actual DNS route remain distinct; unknown, old and paused states invent no TLS cause")
        for mode in ["encrypted", "network", "direct"] {
            who.status = engineStatus(running: false, mode: mode, label: "Quad9", yielded: true)
            try require(who.resolutionKind == nil && who.badgeKind == nil && who.menuBarSymbol == "shield", "A stopped engine kept claiming a stale resolution mode (\(mode))")
        }
        who.status = engineStatus(mode: "encrypted", label: "Quad9", health: healthy)
        who.prefs.manage_system_dns = false
        try require(who.resolutionKind == nil && who.badgeKind == nil, "An engine that does not manage the system DNS claimed the Mac's resolution")
        who.prefs.manage_system_dns = true
        who.prefs.enabled = false
        try require(who.resolutionKind == nil && who.badgeKind == nil, "Paused DNS kept claiming a resolution path")
        who.prefs.enabled = true
        tests.append("A stopped engine, an unmanaged system DNS and an intentional pause claim no resolution path")
        for label in [nil, "", "  \n "] as [String?] {
            who.status = engineStatus(mode: "encrypted", label: label, health: healthy)
            guard case .delegated(let name)? = who.resolutionKind else { throw NSError(domain: "PowerChecks", code: 2, userInfo: [NSLocalizedDescriptionKey: "A nameless fallback lost its delegated path"]) }
            try require(!name.isEmpty && name == L("un DNS tiers") && who.connectionDetail.contains(name), "A fallback without a label produced an empty name")
        }
        who.status = engineStatus(mode: "encrypted", label: " Quad9\n", health: healthy)
        try require(who.resolutionKind == .delegated("Quad9"), "The fallback name was not trimmed")
        tests.append("An encrypted fallback without a label gets a generic non-empty name; a padded label is trimmed")
        for (mode, yielded, expected) in [(nil, true, ResolutionKind.carrier), (nil, false, .sovereign), ("direct", true, .carrier), ("direct", nil, .sovereign),
                                          ("network", nil, .carrier), ("network", false, .carrier), ("network", true, .carrier)] as [(String?, Bool?, ResolutionKind)] {
            who.status = engineStatus(mode: mode, yielded: yielded, health: healthy)
            try require(who.resolutionKind == expected && who.badgeKind == expected, "Wrong path for mode \(mode ?? "absent") and yielded \(String(describing: yielded))")
            try require((who.connectionDetail == carrierNeutralText) == (expected == .carrier), "The detail line and the badge disagree about the carrier (mode \(mode ?? "absent"), yielded \(String(describing: yielded)))")
            try require(who.menuBarSymbol == (expected == .carrier ? "exclamationmark.shield" : "checkmark.shield.fill"), "The menu bar icon and the badge disagree (mode \(mode ?? "absent"), yielded \(String(describing: yielded)))")
        }
        tests.append("The carrier path comes from one source: the detail line, title, badge and menu bar icon agree whether the engine says network or only yielded")
        // The carrier is blamed only when the engine measured the refusal; otherwise the line states what the Mac does.
        for (failure, reason, expectedText) in [("AUTHORITATIVE_DNS_REFUSED", nil, carrierText), (nil, "AUTHORITATIVE_DNS_REFUSED", carrierNeutralText),
                                                ("AUTHORITATIVE_DNS_UNREACHABLE", nil, carrierNeutralText), (nil, nil, carrierNeutralText)] as [(String?, String?, String)] {
            for state in ["healthy", "degraded", "recovering", "checking"] {
                who.status = engineStatus(mode: "network", yielded: true, health: RecursiveHealth(state: state, upstream_attempt_reason: reason, network_failure: failure))
                try require(who.resolutionKind == .carrier && who.connectionDetail == expectedText, "The carrier line stated an unmeasured cause or lost a measured one (failure \(failure ?? "none"), reason \(reason ?? "none"), state \(state))")
            }
        }
        for mode in [nil, "direct"] as [String?] {
            who.status = engineStatus(mode: mode, yielded: true, health: RecursiveHealth(state: "degraded", network_failure: "AUTHORITATIVE_DNS_REFUSED"))
            try require(who.resolutionKind == .carrier && who.connectionDetail == carrierText, "A yielded engine with a measured refusal did not blame the carrier (mode \(mode ?? "absent"))")
        }
        tests.append("The carrier line blames the operator only on a measured authoritative refusal, and stays neutral otherwise")
        for mode in ["teleport", "Direct", "ENCRYPTED", " direct"] {
            who.status = engineStatus(mode: mode, label: "Quad9", yielded: false, health: healthy)
            try require(who.resolutionKind == nil && who.badgeKind == nil, "An unknown resolution mode was guessed as \(mode)")
        }
        tests.append("An unknown resolution mode claims nothing instead of defaulting to sovereign")
        for (state, shown) in [(nil, false), ("checking", false), ("degraded", false), ("recovering", false), ("offline", false), ("inconclusive", false), ("healthy", true), ("partial", true)] as [(String?, Bool)] {
            who.status = engineStatus(health: state.map { RecursiveHealth(state: $0, checked_at: Date().timeIntervalSince1970) })
            try require(who.resolutionKind == .sovereign && (who.badgeKind == .sovereign) == shown, "The sovereign badge was \(shown ? "hidden" : "shown") in health state \(state ?? "absent")")
            try require(who.menuBarSymbol == (shown ? "checkmark.shield.fill" : "shield.lefthalf.filled"), "The menu bar icon did not follow the badge in health state \(state ?? "absent")")
        }
        who.status = engineStatus(health: RecursiveHealth(state: "degraded", network_failure: "AUTHORITATIVE_DNS_REFUSED"))
        try require(who.badgeKind == nil && who.menuBarSymbol == "shield.lefthalf.filled", "The sovereign badge was shown while the network refuses direct DNS")
        who.status = engineStatus(health: RecursiveHealth(state: "degraded", upstream_attempt_reason: "AUTHORITATIVE_DNS_UNREACHABLE"))
        try require(who.badgeKind == nil && who.menuBarSymbol == "shield.lefthalf.filled", "The sovereign badge was shown while the authorities are unreachable")
        tests.append("The sovereign badge and its icon wait for a first check and disappear while nothing resolves or the check is inconclusive")
        for state in ["policy_limited", "unknown", "inconclusive"] {
            who.status = engineStatus(health: RecursiveHealth(state: state))
            try require(who.badgeKind == nil && !who.connectionDetail.contains("prêt") && !who.recursionDegraded, "An unconfirmed check claimed readiness or an outage: \(state)")
        }
        for offset in [-180.0, 60.0] {
            who.status = engineStatus(health: RecursiveHealth(state: "healthy", checked_at: Date().timeIntervalSince1970 + offset))
            try require(who.checkUnconfirmed && who.badgeKind == nil && !who.connectionDetail.contains("prêt"), "An outdated or future check claimed readiness")
        }
        who.status = engineStatus(health: healthy)
        let freshPrefs = SnapshotFixture(who.prefs)
        freshPrefs.release()
        await who.refreshSnapshot { throw NSError(domain: "Fixture", code: 1) }
        try require(who.refreshError != nil && who.badgeKind == nil && !who.canEditPreferences && who.systemDNSSummary == L("Non vérifié"), "A failed read kept an old success or enabled stale edits")
        try require(who.powerDetail == who.connectionDetail && !who.powerDetail.contains("prêt"), "VoiceOver announced success after a failed read")
        var staleSaveRefused = false
        who.save(who.prefs, configure: { _ in fatalError("Saved stale preferences") }, failure: { _ in staleSaveRefused = true })
        try require(staleSaveRefused, "Stale settings should be read-only")
        await who.refreshSnapshot { try freshPrefs.inspect() }
        try require(who.refreshError == nil && who.canEditPreferences && who.badgeKind == .sovereign && who.systemDNSSummary == "KORBEN DNS", "A good read failed to clear the temporary warning")
        tests.append("Limited, unknown, stale and failed checks cannot claim readiness or overwrite unread preferences")
        for state in ["checking", "degraded", "offline", "healthy", "inconclusive"] {
            who.status = engineStatus(mode: "encrypted", label: "Quad9", health: RecursiveHealth(state: state))
            try require(who.badgeKind == .delegated("Quad9") && who.menuBarSymbol == "lock.shield", "The delegated path disappeared in health state \(state)")
            who.status = engineStatus(mode: "network", yielded: true, health: RecursiveHealth(state: state))
            try require(who.badgeKind == .carrier && who.menuBarSymbol == "exclamationmark.shield", "The carrier path disappeared in health state \(state)")
        }
        who.status = engineStatus(mode: "encrypted", label: "Quad9", health: RecursiveHealth(state: "degraded"))
        try require(who.connectionDetail == L("Les recherches DNS échouent. Vérification automatique en cours…"), "A failing lookup hid behind the delegated line")
        who.status = engineStatus(mode: "encrypted", label: "Quad9", health: RecursiveHealth(state: "degraded", network_failure: "AUTHORITATIVE_DNS_REFUSED"))
        try require(who.connectionDetail == refusalText, "A confirmed refusal hid behind the delegated line")
        who.status = engineStatus(mode: "encrypted", label: "Quad9", health: RecursiveHealth(state: "offline"))
        try require(who.connectionDetail == L("Le réseau n’est pas disponible. Le DNS local reste actif."), "An absent network hid behind the delegated line")
        who.status = engineStatus(mode: "encrypted", label: "Quad9", health: RecursiveHealth(state: "partial", checked_at: Date().timeIntervalSince1970))
        try require(who.connectionDetail.contains("Quad9"), "A single failed probe replaced the delegated line")
        who.status = engineStatus(mode: "network", yielded: true, health: RecursiveHealth(state: "degraded"))
        try require(who.connectionDetail == carrierNeutralText, "The carrier line was hidden by a health message")
        who.status = engineStatus(mode: "network", yielded: true, health: RecursiveHealth(state: "degraded", network_failure: "AUTHORITATIVE_DNS_REFUSED"))
        try require(who.connectionDetail == carrierText, "The carrier line was hidden by a health message")
        tests.append("Delegated and carrier badges stay visible in every health state; health messages take precedence over the delegated line")
        let longName = String(repeating: "x", count: 40)
        who.status = engineStatus(mode: "encrypted", label: longName, health: healthy)
        try require(who.connectionDetail.contains(String(repeating: "x", count: 24) + "…") && !who.connectionDetail.contains(String(repeating: "x", count: 25)) && who.resolutionKind == .delegated(longName), "A long server name was not shortened in the detail line only")
        try require(ResolutionKind.shortened("Quad9") == "Quad9" && ResolutionKind.shortened(String(repeating: "y", count: 24)) == String(repeating: "y", count: 24) && ResolutionKind.shortened(String(repeating: "y", count: 25)) == String(repeating: "y", count: 24) + "…", "Name shortening boundaries are wrong")
        tests.append("A long personal server name is shortened to 24 characters in the detail line")
        who.status = engineStatus(health: healthy)
        let leaving = PowerFixture(running: true)
        who.power(execute: { try leaving.execute($0) }, confirmationTimeout: .milliseconds(300))
        try require(who.powerAction == .stopping && who.resolutionKind == .sovereign && who.badgeKind == nil && who.menuBarSymbol == "shield.lefthalf.filled", "The badge or the icon kept claiming a path during a power transition")
        try await waitUntil { !who.busy }
        tests.append("No resolution badge is shown while a power operation is pending")
        // macOS does not send its DNS to the engine: no sovereign or delegated claim is true, whatever the health says.
        // The carrier path is the engine's own statement and survives every route.
        let externalRoute = DNSRoute(local_default: false, tailscale_override: false, default_servers: ["172.20.10.1"], message: "")
        let mixedRoute = DNSRoute(local_default: false, tailscale_override: false, default_servers: ["127.0.0.1", "172.20.10.1"], message: "")
        let tailscaleRoute = DNSRoute(local_default: false, tailscale_override: true, default_servers: ["100.100.100.100"], message: "")
        // macOS announces no general DNS at all: nothing reaches the engine either.
        let emptyRoute = DNSRoute(local_default: false, tailscale_override: false, default_servers: [], message: "")
        for (label, route) in [("external", externalRoute), ("mixed", mixedRoute), ("tailscale", tailscaleRoute), ("empty", emptyRoute), ("unread", nil)] as [(String, DNSRoute?)] {
            who.route = route
            for mode in [nil, "", "direct"] as [String?] {
                who.status = engineStatus(mode: mode, health: healthy)
                try require(who.resolutionKind == nil && who.badgeKind == nil && who.menuBarSymbol == "shield.lefthalf.filled", "A direct engine claimed sovereign resolution on a \(label) route (mode \(mode ?? "absent"))")
            }
            who.status = engineStatus(mode: "encrypted", label: "Quad9", health: healthy)
            try require(who.resolutionKind == nil && who.badgeKind == nil && who.menuBarSymbol == "shield.lefthalf.filled" && !who.connectionDetail.contains("Quad9"), "An encrypted fallback was claimed on a \(label) route")
            who.status = engineStatus(mode: "network", yielded: true, health: healthy)
            try require(who.resolutionKind == .carrier && who.badgeKind == .carrier && who.menuBarSymbol == "exclamationmark.shield", "The carrier path was lost on a \(label) route")
            who.status = engineStatus(yielded: true, health: healthy)
            try require(who.resolutionKind == .carrier && who.badgeKind == .carrier, "A yielded engine lost the carrier path on a \(label) route")
            who.status = engineStatus(mode: "teleport", health: healthy)
            try require(who.resolutionKind == nil && who.badgeKind == nil, "An unknown mode claimed a path on a \(label) route")
        }
        who.route = localRoute
        who.status = engineStatus(health: healthy)
        try require(who.badgeKind == .sovereign, "The sovereign claim did not come back with the local route")
        tests.append("No sovereign or delegated claim while macOS uses another DNS, Tailscale's DNS, no general DNS or a route still being read; the carrier path stays")
        let ordinary = try JSONDecoder().decode(EncryptedUpstream.self, from: Data(#"{"label":"Perso","tls_name":"dns.example.org","addresses":["192.0.2.10"],"port":8853,"country":"","client_subnet":true}"#.utf8))
        try require(ordinary.client_subnet && ordinary.port == 8853 && ordinary == (try JSONDecoder().decode(EncryptedUpstream.self, from: JSONEncoder().encode(ordinary))), "An encrypted upstream did not survive a round trip")
        let bare = try JSONDecoder().decode(Preferences.self, from: Data(#"{"enabled":true,"encrypted_fallback":{"label":"Perso","tls_name":"dns.example.org","addresses":["192.0.2.10"]}}"#.utf8))
        try require(bare.encrypted_fallback?.client_subnet == false && bare.encrypted_fallback?.port == 853 && bare.encrypted_fallback?.country == "", "A record without optional keys broke the preferences")
        try require(!bare.encrypted_fallback_always, "Old preferences enabled immediate third-party DNS")
        let automaticJSON = try JSONSerialization.jsonObject(with: JSONEncoder().encode(bare)) as! [String: Any]
        try require(automaticJSON["encrypted_fallback_always"] == nil, "The default false flag broke older strict services by sending an unknown setting")
        var forced = bare
        forced.encrypted_fallback_always = true
        let forcedJSON = try JSONSerialization.jsonObject(with: JSONEncoder().encode(forced)) as! [String: Any]
        try require(forcedJSON["encrypted_fallback_always"] as? Bool == true && (try JSONDecoder().decode(Preferences.self, from: JSONEncoder().encode(forced))).encrypted_fallback_always, "Explicit encrypted DNS did not survive a preference round trip")
        forced.selectFallback(nil)
        let removedJSON = try JSONSerialization.jsonObject(with: JSONEncoder().encode(forced)) as! [String: Any]
        try require(forced.encrypted_fallback == nil && !forced.encrypted_fallback_always && removedJSON["encrypted_fallback_always"] == nil, "Removing the provider retained an invalid manual setting")
        tests.append("Legacy preferences default to automatic DNS and omit the false flag; an explicit choice round trips and removing its provider clears both fields")
        let direct = EncryptedUpstream(label: "Perso", tls_name: "dns.example.org", addresses: ["192.0.2.10"], port: 853, country: "", client_subnet: true)
        try require(direct.client_subnet, "The memberwise initializer was lost")
        tests.append("An encrypted upstream without client_subnet, port or country still decodes, with the engine's defaults")
        for (input, expected) in [("1.1.1.1, 9.9.9.9", ["1.1.1.1", "9.9.9.9"]), ("1.1.1.1 2606:4700:4700::1111", ["1.1.1.1", "2606:4700:4700::1111"]), (" 1.1.1.1,\n9.9.9.9 ,", ["1.1.1.1", "9.9.9.9"])] {
            try require(CustomResolverInput.addresses(input) == expected, "Valid addresses were refused: \(input)")
        }
        for input in ["", " , ", "dns.example.org", "1.1.1", "127.1", "1", "0x7f.1", "01.1.1.1", "256.1.1.1", "1.1.1.1.1", "fe80::1%en0", "1.1.1.1, nope", "1.1.1.1;9.9.9.9"] {
            try require(CustomResolverInput.addresses(input) == nil, "Invalid addresses were accepted: \(input)")
        }
        for (input, expected) in [("853", 853), (" 8853 ", 8853), ("1", 1), ("65535", 65535)] {
            try require(CustomResolverInput.port(input) == expected, "A valid port was refused: \(input)")
        }
        for input in ["", "0", "-1", "65536", "99999", "abc", "85 3"] {
            try require(CustomResolverInput.port(input) == nil, "An invalid port was accepted: \(input)")
        }
        tests.append("The personal-server form rejects malformed addresses and out-of-range ports before the engine sees them")
        let model = Model(pollingEnabled: false)
        model.installed = true; model.prefs.enabled = false
        let starting = PowerFixture(running: false)
        model.power(execute: { try starting.execute($0) })
        try require(model.busy && model.powerAction == .starting && model.powerTitle == "Activation en cours…", "No immediate click feedback")
        model.power(execute: { try starting.execute($0) })
        try await waitUntil { starting.snapshotCount > 0 }
        try require(starting.commandCount == 1 && model.busy && model.powerAction == .starting && !model.active, "Command acknowledgement ended the pending state or duplicated the command")
        tests.append("Immediate activation feedback; duplicate click ignored; pending survives command acknowledgement")
        starting.setRunning(true)
        try await waitUntil { !model.busy }
        try require(model.active && model.powerAction == nil && model.powerTitle == "Désactiver", "Fresh running snapshot did not finish activation")
        tests.append("Fresh running snapshot confirms activation and restores the stop action")

        let stopping = PowerFixture(running: true)
        model.power(execute: { try stopping.execute($0) })
        try require(model.powerAction == .stopping && model.powerTitle == "Désactivation en cours…", "No immediate stop feedback")
        try await waitUntil { stopping.snapshotCount > 0 }
        try require(model.busy && stopping.lastCommand == "service-stop", "Stop ended before the paused snapshot")
        stopping.setRunning(false)
        try await waitUntil { !model.busy }
        try require(!model.active && model.powerAction == nil && model.powerTitle == "Activer", "Paused snapshot did not finish the stop")
        tests.append("Stop remains pending until the service confirms paused")

        let failing = PowerFixture(running: false, fails: true)
        model.prefs.enabled = false
        model.power(execute: { try failing.execute($0) })
        try await waitUntil { !model.busy }
        try require(model.error?.contains("Erreur simulée") == true && model.powerAction == nil && model.powerTitle == "Réessayer", "Failure left a spinner or hid the error")
        model.prefs.enabled = true
        // Reproduce the intent left enabled by a failed activation.
        let retrying = PowerFixture(running: false)
        model.power(execute: { try retrying.execute($0) })
        try await waitUntil { retrying.snapshotCount > 0 }
        try require(retrying.lastCommand == "service-start", "Retry stopped the service instead of starting it")
        retrying.setRunning(true)
        try await waitUntil { !model.busy }
        tests.append("Failure restores a retry action; retry starts even if the saved intent is enabled")

        let slow = PowerFixture(running: true)
        model.power(execute: { try slow.execute($0) }, confirmationTimeout: .milliseconds(400))
        try await waitUntil { !model.busy }
        try require(model.powerAction == nil && model.error?.contains("n’a pas été confirmé") == true, "An unconfirmed transition remained pending forever")
        tests.append("Unconfirmed transition has a bounded wait and an explicit error")

        let previousZones = model.prefs.zones
        var changed = model.prefs
        changed.zones.append(PrivateZone(suffix: "atelier", records: [PrivateRecord(host: "photos", ip: "192.168.1.30")]))
        var failedSave: Bool?
        model.save(changed, configure: { _ in throw NSError(domain: "SaveFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "Extension refusée"]) }, completion: { failedSave = $0 })
        try await waitUntil { !model.busy }
        try require(failedSave == false && model.prefs.zones == previousZones && model.error == "Extension refusée", "Rejected settings changed preferences or reported success")
        tests.append("Rejected settings preserve preferences and report failure so the editor remains open")
        var successfulSave: Bool?
        model.save(changed, configure: { _ in }, completion: { successfulSave = $0 })
        try await waitUntil { !model.busy }
        try require(successfulSave == true && model.prefs.zones == changed.zones && model.error == nil, "Accepted settings did not update the displayed services")
        tests.append("Accepted settings update the service list and report success to the editor")
        let choice = Model(pollingEnabled: false)
        choice.installed = true
        choice.status = engineStatus(mode: "direct", health: healthy)
        choice.route = localRoute
        choice.prefs.selectFallback(bare.encrypted_fallback)
        var immediate = choice.prefs
        immediate.encrypted_fallback_always = true
        var choiceFailure: String?
        choice.save(immediate, configure: { _ in throw NSError(domain: "ChoiceFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "Option refusée"]) }, failure: { choiceFailure = $0 })
        try await waitUntil { !choice.busy }
        try require(!choice.prefs.encrypted_fallback_always && choiceFailure == "Option refusée" && choice.resolutionKind == .sovereign, "A rejected manual DNS setting changed the saved intent or actual route")
        let choices = PreferencesFixture()
        choice.save(immediate, configure: { value in Thread.sleep(forTimeInterval: 0.15); try choices.configure(value) })
        try require(choice.busy && !choice.prefs.encrypted_fallback_always && choice.resolutionKind == .sovereign, "Changing the DNS option gave no immediate busy feedback or claimed success before saving")
        choice.save(choice.prefs, configure: { try choices.configure($0) })
        try await waitUntil { !choice.busy }
        try require(choices.writeCount == 1 && choices.lastValue?.encrypted_fallback_always == true && choice.prefs.encrypted_fallback_always && choice.resolutionKind == .sovereign, "A busy UI sent duplicate writes or mistook saved intent for the actual DNS route")
        var removed = choice.prefs
        removed.selectFallback(nil)
        choice.save(removed, configure: { try choices.configure($0) })
        try await waitUntil { !choice.busy }
        try require(choices.writeCount == 2 && choices.lastValue?.encrypted_fallback == nil && choices.lastValue?.encrypted_fallback_always == false, "Provider removal was not one atomic settings write")
        var inconsistent = choice.prefs
        inconsistent.encrypted_fallback_always = true
        choice.save(inconsistent, configure: { try choices.configure($0) })
        try await waitUntil { !choice.busy }
        try require(choices.lastValue?.encrypted_fallback_always == false && !choice.prefs.encrypted_fallback_always, "The settings boundary sent force=true without a provider")
        tests.append("Saving immediate DNS shows busy feedback, ignores duplicate requests and atomically clears the flag with its provider")
        let racing = connectionModel()
        racing.prefs.selectFallback(receiptProvider)
        let staleRead = SnapshotFixture(racing.prefs)
        let pollingRead = Task { await racing.refreshSnapshot(inspect: { try staleRead.inspect() }) }
        try await waitUntil { staleRead.readCount == 1 }
        var latestChoice = racing.prefs
        latestChoice.encrypted_fallback_always = true
        let racingWrites = PreferencesFixture()
        racing.save(latestChoice, configure: { try racingWrites.configure($0) })
        try await waitUntil { !racing.busy }
        try require(racing.prefs.encrypted_fallback_always && racingWrites.lastValue?.encrypted_fallback_always == true, "The chosen DNS option was not committed before the delayed poll completed")
        staleRead.release()
        await pollingRead.value
        try require(racing.prefs.encrypted_fallback_always, "A delayed inspect overwrote a completed preference save with its older force=false snapshot")
        var unrelatedChange = racing.prefs
        unrelatedChange.activity_until = 12_345
        racing.save(unrelatedChange, configure: { try racingWrites.configure($0) })
        try await waitUntil { !racing.busy }
        try require(racingWrites.writeCount == 2 && racingWrites.lastValue?.encrypted_fallback_always == true && racingWrites.lastValue?.activity_until == 12_345, "An unrelated follow-up save persisted an obsolete fallback setting")
        tests.append("A delayed inspect from before a completed settings save cannot revert the chosen DNS option or leak its old value into a later unrelated save")
        let whileSaving = connectionModel()
        whileSaving.prefs.selectFallback(receiptProvider); whileSaving.prefs.encrypted_fallback_always = true
        var olderChoice = whileSaving.prefs; olderChoice.encrypted_fallback_always = false
        let readDuringSave = SnapshotFixture(olderChoice)
        let readWhileSaving = Task { await whileSaving.refreshSnapshot(inspect: { try readDuringSave.inspect() }) }
        try await waitUntil { readDuringSave.readCount == 1 }
        var pendingChoice = whileSaving.prefs; pendingChoice.share_lan = true
        let delayedWrite = PreferencesFixture(blocked: true)
        whileSaving.save(pendingChoice, configure: { try delayedWrite.configure($0) })
        try await waitUntil { delayedWrite.writeCount == 1 }
        readDuringSave.release(); await readWhileSaving.value
        try require(whileSaving.busy && whileSaving.prefs.encrypted_fallback_always && !whileSaving.prefs.share_lan, "A poll arriving during configure applied obsolete preferences or presented an uncommitted change")
        delayedWrite.release(); try await waitUntil { !whileSaving.busy }
        try require(whileSaving.prefs.encrypted_fallback_always && whileSaving.prefs.share_lan, "The accepted configure result was not applied after rejecting a stale poll")
        tests.append("A poll completing during configure cannot alter displayed preferences or claim the pending write is committed")
        let busyRead = SnapshotFixture(olderChoice)
        whileSaving.busy = true
        await whileSaving.refreshSnapshot(inspect: { try busyRead.inspect() })
        try require(busyRead.readCount == 0 && whileSaving.prefs.encrypted_fallback_always, "A busy model initiated an inspect request or altered preferences")
        whileSaving.busy = false
        busyRead.release()
        await whileSaving.refreshSnapshot(inspect: { try busyRead.inspect() })
        try require(busyRead.readCount == 1 && !whileSaving.prefs.encrypted_fallback_always && !whileSaving.prefs.share_lan, "A genuinely newer service snapshot was discarded after operations finished")
        tests.append("Busy polling issues no inspect request; a fresh snapshot after operations still synchronizes authoritative preferences")
        let domains = Model(pollingEnabled: false)
        domains.installed = true
        domains.status = ResolverStatus(running: true, phase: "recursive_local_root", message: "Laboratory state", root: nil, last_refresh_error: nil, queries: 0, cache_hits: 0, doh_queries: 0, certificate_warning: nil)
        domains.prefs.zones = [PrivateZone(suffix: "atelier", records: [PrivateRecord(host: "photos", ip: "192.168.1.30"), PrivateRecord(host: "stockage", ip: "fd12:3456::1")])]
        let baseline = domains.prefs.zones
        let configuration = PreferencesFixture()
        var outcome: PrivateDomainSaveResult?
        domains.addPrivateZone(" .ATELIER. ", configure: { try configuration.configure($0) }, completion: { outcome = $0 })
        try require(outcome == .duplicate && configuration.writeCount == 0 && domains.prefs.zones == baseline && domains.error == nil && !domains.busy && domains.active, "A duplicate extension contacted or disturbed the service")
        tests.append("Duplicate extension with case, dots and whitespace is refused before any service command")

        outcome = nil
        domains.addPrivateRecord(" PHOTOS. ", ip: " 192.168.1.30 ", suffix: ".ATELIER", configure: { try configuration.configure($0) }, completion: { outcome = $0 })
        try require(outcome == .duplicate && configuration.writeCount == 0 && domains.prefs.zones == baseline && domains.error == nil && !domains.busy && domains.active, "A duplicate record became a global service error")
        tests.append("Duplicate name and IPv4 address leaves the active service and global error unchanged")

        outcome = nil
        domains.addPrivateRecord("STOCKAGE", ip: "FD12:3456:0:0:0:0:0:1", suffix: "atelier", configure: { try configuration.configure($0) }, completion: { outcome = $0 })
        try require(outcome == .duplicate && configuration.writeCount == 0 && domains.error == nil, "Equivalent IPv6 spellings were treated as different addresses")
        tests.append("Equivalent IPv6 spellings are recognized as the same private record")

        outcome = nil
        domains.addPrivateRecord("photos", ip: "192.168.1.31", suffix: "atelier", configure: { try configuration.configure($0) }, completion: { outcome = $0 })
        try await waitUntil { !domains.busy }
        try require(outcome == .saved && configuration.writeCount == 1 && domains.prefs.zones[0].records.count == 3 && domains.active, "A distinct address for the same name was refused")
        tests.append("A name may still have multiple distinct IP addresses")

        outcome = nil
        domains.addPrivateRecord("videos", ip: "192.168.1.30", suffix: "atelier", configure: { try configuration.configure($0) }, completion: { outcome = $0 })
        try await waitUntil { !domains.busy }
        try require(outcome == .saved && configuration.writeCount == 2 && domains.prefs.zones[0].records.count == 4, "Two names could not share an IP address")
        tests.append("Different names may share one service address")

        outcome = nil
        let beforeRejection = domains.prefs.zones
        let rejected = PreferencesFixture(fails: true)
        domains.addPrivateRecord("musique", ip: "192.168.1.32", suffix: "atelier", configure: { try rejected.configure($0) }, completion: { outcome = $0 })
        try await waitUntil { !domains.busy }
        try require(outcome == .failed("Adresse refusée") && domains.error == nil && domains.prefs.zones == beforeRejection && domains.active, "A form rejection contaminated the menu or changed active preferences")
        tests.append("Private form errors stay local and preserve the running service and existing records")

        let quitFailure = Model(pollingEnabled: false)
        let refused = await quitFailure.prepareToQuit(execute: { args in
            guard args == ["service-shutdown"] else { fatalError("Unexpected quit command") }
            throw NSError(domain: "QuitFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "Restauration impossible"])
        })
        try require(!refused && !quitFailure.quitting && !quitFailure.busy && quitFailure.error == "Restauration impossible", "Quit hid a shutdown failure or left a stuck transition")
        let quitSuccess = Model(pollingEnabled: false)
        let closing = Task { @MainActor in await quitSuccess.prepareToQuit(execute: { args in
            guard args == ["service-shutdown"] else { fatalError("Unexpected quit command") }
            Thread.sleep(forTimeInterval: 0.2)
            return Data("{\"stopped\":true}".utf8)
        }) }
        try await Task.sleep(for: .milliseconds(50))
        try require(quitSuccess.busy && quitSuccess.quitting && quitSuccess.powerAction == .stopping, "Quit did not wait visibly for shutdown confirmation")
        let completed = await closing.value
        try require(completed, "Confirmed shutdown did not allow quitting")
        tests.append("Quit waits for service shutdown; a shutdown failure keeps the UI open and retryable")
        let suiteName = "KorbenDNS.StartupTest.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let startup = Model(pollingEnabled: false)
        startup.prefs.enabled = true
        startup.setStartupDNS(false, defaults: defaults)
        try require(!startup.startupDNSActive && !defaults.bool(forKey: "dnsOnOpen") && startup.prefs.enabled, "Paused launch preference changed the running service")
        startup.setStartupDNS(true, defaults: defaults)
        try require(startup.startupDNSActive && defaults.bool(forKey: "dnsOnOpen"), "Active launch preference was not saved")
        tests.append("Launch mode persists independently and never changes current DNS intent")
        let waking = Model(pollingEnabled: false)
        waking.installed = true; waking.prefs.enabled = true
        let wake = PowerFixture(running: true)
        for _ in 0..<8 { waking.resumed(execute: { try wake.execute($0) }) }
        try await waitUntil { wake.commandCount == 1 }
        try await Task.sleep(for: .milliseconds(650))
        try require(wake.commandCount == 1 && wake.lastCommand == "reconnect" && waking.prefs.enabled && !waking.busy, "Wake was duplicated or changed the saved DNS intent")
        tests.append("Wake bursts send a single reconnect without changing DNS intent or blocking manual stop")
        waking.busy = true
        waking.resumed(execute: { try wake.execute($0) })
        try await Task.sleep(for: .milliseconds(750))
        try require(wake.commandCount == 1, "Wake interrupted a pending operation")
        waking.busy = false
        try await waitUntil { wake.commandCount == 2 }
        tests.append("Wake reconnect waits for an ongoing operation instead of losing the notification")
        let delayedWake = PowerFixture(running: true, failuresBeforeSuccess: 1)
        waking.resumed(execute: { try delayedWake.execute($0) })
        try await waitUntil { delayedWake.commandCount == 2 }
        try require(waking.prefs.enabled && !waking.busy && waking.error == nil, "A transient reconnect failure lost wake intent or disturbed manual controls")
        tests.append("A temporarily unavailable controller is retried after wake without changing DNS intent")
        waking.resumed(execute: { try wake.execute($0) }); waking.prefs.enabled = false
        try await Task.sleep(for: .milliseconds(750))
        try require(wake.commandCount == 2 && !waking.prefs.enabled, "A pause between notification and reconnect was overridden")
        waking.resumed(execute: { try wake.execute($0) })
        try await Task.sleep(for: .milliseconds(750))
        try require(wake.commandCount == 2 && !waking.prefs.enabled, "A paused DNS was activated after wake")
        tests.append("Wake while paused, including a pause during debounce, never starts DNS")
        let oldFilters = try JSONDecoder().decode(DNSFilterSettings.self, from: Data("{\"enabled\":true,\"sources\":[],\"allow\":[\"ok.example.org\"]}".utf8))
        try require(oldFilters.block.isEmpty && oldFilters.enabled && oldFilters.allow == ["ok.example.org"], "Old filtering preferences did not migrate")
        let cdnList = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt"
        try require(DNSFilterInput.url(cdnList) == cdnList, "The HaGeZi CDN version was lost")
        try require(DNSFilterInput.url("https://reader@cdn.jsdelivr.net/list@latest.txt") == nil, "List credentials accepted")
        for (input, expected) in [(" Ads.Example.ORG. ", "ads.example.org"), ("|ADS.example.org|", "ads.example.org"), ("*.Example.ORG.", "*.example.org"), ("||Example.ORG.^", "||example.org^")] {
            try require(DNSFilterInput.blockRule(input) == expected, "Block rule normalization differs from the engine: \(input)")
        }
        for input in ["*", "*.com", "ad*.example.org", "example.*", "||*.example.org^", "/ads.*/", "@@||example.org^", "||example.org^$important", "https://example.org/ads", "example.org\nserver:", "x.rpz-ip", "127.0.0.1"] {
            try require(DNSFilterInput.blockRule(input) == nil, "Unsafe or unsupported block rule accepted: \(input)")
        }
        tests.append("Personal filter forms normalize duplicates, reject unsupported patterns and migrate old settings without data loss")
        ProcessHardening.resetExceptionPorts()
        let p1Base = Preferences()
        var p1Routine = p1Base
        p1Routine.enabled = false; p1Routine.manage_system_dns = false; p1Routine.activity_until = 99
        p1Routine.zones = [PrivateZone(suffix: "lab", records: [])]
        p1Routine.filtering.enabled = true
        try require(!SensitiveChangeAuthorization.requiresAuthorization(from: p1Base, to: p1Routine), "Routine settings must not require authorization")
        var p1Lan = p1Base; p1Lan.share_lan = true
        try require(SensitiveChangeAuthorization.requiresAuthorization(from: p1Base, to: p1Lan), "share_lan must require authorization")
        var p1Relay = p1Base; p1Relay.relay = RelayPreferences(mode: .custom, url: "https://relay.example.net", bootstrap_ip: "198.51.100.10")
        try require(SensitiveChangeAuthorization.requiresAuthorization(from: p1Base, to: p1Relay), "relay change must require authorization")
        var p1Fallback = p1Base; p1Fallback.encrypted_fallback = EncryptedUpstream(label: "Quad9", tls_name: "dns10.quad9.net", addresses: ["9.9.9.10"], port: 853, country: "CH", client_subnet: false)
        try require(SensitiveChangeAuthorization.requiresAuthorization(from: p1Base, to: p1Fallback), "encrypted_fallback change must require authorization")
        var p1Forced = p1Fallback; p1Forced.encrypted_fallback_always = true
        try require(SensitiveChangeAuthorization.requiresAuthorization(from: p1Fallback, to: p1Forced), "encrypted_fallback_always change must require authorization")
        var lookupFailedWithENOENT = false
        do {
            _ = try MachControl.lookupService("info.korben.dnspersonnel.missing.\(UUID().uuidString)")
        } catch let error as POSIXError where error.code == .ENOENT {
            lookupFailedWithENOENT = true
        }
        try require(lookupFailedWithENOENT, "Missing Mach service lookup must map BOOTSTRAP_UNKNOWN_SERVICE to ENOENT")
        // Exercise MachControl.exchange against an in-process test server running as non-root.
        var rawTestPort = mach_port_t(MACH_PORT_NULL)
        try require(mach_port_allocate(mach_task_self_, MACH_PORT_RIGHT_RECEIVE, &rawTestPort) == KERN_SUCCESS, "Failed to allocate test Mach port")
        try require(mach_port_insert_right(mach_task_self_, rawTestPort, rawTestPort, mach_msg_type_name_t(MACH_MSG_TYPE_MAKE_SEND)) == KERN_SUCCESS, "Failed to insert test send right")
        let testPort = rawTestPort
        defer {
            mach_port_deallocate(mach_task_self_, testPort)
            mach_port_mod_refs(mach_task_self_, testPort, MACH_PORT_RIGHT_RECEIVE, -1)
        }
        let responder: @Sendable (Int32) -> Void = { replyID in
            let headerSize = MemoryLayout<mach_msg_header_t>.size
            var rcv = [UInt8](repeating: 0, count: 4096)
            let kr = rcv.withUnsafeMutableBytes { raw in
                mach_msg(raw.baseAddress!.assumingMemoryBound(to: mach_msg_header_t.self), MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, 4096, testPort, 2000, mach_port_name_t(MACH_PORT_NULL))
            }
            guard kr == KERN_SUCCESS else { return }
            let replyPort: mach_port_t = rcv.withUnsafeBytes { $0.load(as: mach_msg_header_t.self).msgh_remote_port }
            let body = Array(#"{"ok":true}"#.utf8)
            let sendSize = (headerSize + 4 + body.count + 3) & ~3
            var reply = [UInt8](repeating: 0, count: sendSize)
            reply.withUnsafeMutableBytes { raw in
                let header = raw.baseAddress!.assumingMemoryBound(to: mach_msg_header_t.self)
                header.pointee.msgh_bits = UInt32(MACH_MSG_TYPE_MOVE_SEND_ONCE)
                header.pointee.msgh_size = mach_msg_size_t(sendSize)
                header.pointee.msgh_remote_port = replyPort
                header.pointee.msgh_local_port = mach_port_t(MACH_PORT_NULL)
                header.pointee.msgh_id = replyID
                var len = UInt32(body.count).littleEndian
                withUnsafeBytes(of: &len) { raw.baseAddress!.advanced(by: headerSize).copyMemory(from: $0.baseAddress!, byteCount: 4) }
                body.withUnsafeBytes { raw.baseAddress!.advanced(by: headerSize + 4).copyMemory(from: $0.baseAddress!, byteCount: body.count) }
            }
            _ = reply.withUnsafeMutableBytes { raw in
                mach_msg(raw.baseAddress!.assumingMemoryBound(to: mach_msg_header_t.self), MACH_SEND_MSG | MACH_SEND_TIMEOUT, mach_msg_size_t(sendSize), 0, mach_port_name_t(MACH_PORT_NULL), 1000, mach_port_name_t(MACH_PORT_NULL))
            }
        }
        let t1 = Task.detached { responder(MachControl.replyID) }
        var rejectedNonRoot = false
        do {
            _ = try MachControl.exchange(service: testPort, payload: Data(#"{"op":"inspect"}"#.utf8), timeoutMS: 2000, requireRootReply: true)
        } catch let error as POSIXError where error.code == .EACCES {
            rejectedNonRoot = true
        }
        await t1.value
        try require(rejectedNonRoot, "Non-root Mach reply was unexpectedly accepted when root was required")
        let t2 = Task.detached { responder(MachControl.replyID) }
        let okReply = try MachControl.exchange(service: testPort, payload: Data(#"{"op":"inspect"}"#.utf8), timeoutMS: 2000, requireRootReply: false)
        await t2.value
        try require(String(decoding: okReply, as: UTF8.self) == #"{"ok":true}"#, "MachControl round-trip reply mismatch")
        try require(AppLanguage.serviceMessage("AUTHORIZATION_REQUIRED").contains("confirmation"), "AUTHORIZATION_REQUIRED message missing")
        tests.append("Mach control verifies root reply audit token, maps unknown service to ENOENT, resets exception ports and gates sensitive preferences")
        let result: [String: Any] = ["version": ProcessInfo.processInfo.environment["KORBEN_DNS_TEST_VERSION"] ?? "test", "tests": tests, "scope": "Actual power, quit, settings and private-domain actions with injected replies. No system service, DNS or keychain mutation."]
        print(String(data: try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys]), encoding: .utf8)!)
    }
}
