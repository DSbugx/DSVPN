import Darwin
import Foundation
import CoreFoundation
import os

struct CachedNodeChoice: Equatable, Sendable {
    let endpoint: WARPEndpoint
    let automatic: Bool
    static func resolve(
        _ cache: NodeCache,
        stored: String?,
        measurements: [String: NodeMeasurement] = [:],
        preference: UserSettings.PoPPreference = .asia,
        preferredPoPs: [String] = [],
        excludedPoPs: [String] = []
    ) -> Self? {
        if let stored, stored != "auto", let endpoint = cache.results.first(where: { $0.endpoint.id == stored })?.endpoint {
            return Self(endpoint: endpoint, automatic: false)
        }
        return rankedEndpoints(in: cache, measurements: measurements, preference: preference, preferredPoPs: preferredPoPs, excludedPoPs: excludedPoPs)
            .first.map { Self(endpoint: $0, automatic: true) }
    }

    static func rankedEndpoints(
        in cache: NodeCache,
        measurements: [String: NodeMeasurement],
        preference: UserSettings.PoPPreference = .asia,
        preferredPoPs: [String] = [],
        excludedPoPs: [String] = []
    ) -> [WARPEndpoint] {
        let preferredSet = Set(UserSettings.PoPCatalog.sanitizeExcludedPoPs(preferredPoPs))
        let excludedSet = Set(UserSettings.PoPCatalog.sanitizeExcludedPoPs(excludedPoPs))
        let indexed = Array(cache.results.enumerated())
        var healthy: [(idx: Int, ep: WARPEndpoint, excluded: Bool, preferred: Bool, effMs: Int)] = []
        var failed: [WARPEndpoint] = []
        for (idx, res) in indexed {
            let ep = res.endpoint
            let liveColo = measurements[ep.id]?.exitColo?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let effectiveColo = (liveColo?.isEmpty == false ? liveColo : res.normalizedColo)
            let isExcluded = effectiveColo.map { excludedSet.contains($0) } ?? false
            let isPreferred = !preferredSet.isEmpty && (effectiveColo.map { preferredSet.contains($0) } ?? false)
            let geoAdj: Int = {
                guard preferredSet.isEmpty, let c = effectiveColo else { return 0 }
                switch preference {
                case .asia:
                    if ProbeResult.asianPreferredPoPs.contains(c) { return -15 }
                    if ProbeResult.europePenaltyPoPs.contains(c) { return 80 }
                    return 0
                case .northAmerica:
                    if ProbeResult.northAmericaPreferredPoPs.contains(c) { return -15 }
                    if ProbeResult.europePenaltyPoPs.contains(c) || ProbeResult.asianPreferredPoPs.contains(c) { return 60 }
                    return 0
                case .europe:
                    if ProbeResult.europePenaltyPoPs.contains(c) { return -15 }
                    if ProbeResult.asianPreferredPoPs.contains(c) || ProbeResult.northAmericaPreferredPoPs.contains(c) { return 60 }
                    return 0
                case .latencyOnly:
                    return 0
                }
            }()
            func adjustedMs(_ base: Int) -> Int {
                guard base != Int.max else { return Int.max }
                let (sum, overflow) = base.addingReportingOverflow(geoAdj)
                if overflow { return geoAdj >= 0 ? Int.max : 1 }
                return max(1, sum)
            }
            if let live = measurements[ep.id]?.latencyMS {
                if live < 0 {
                    failed.append(ep)
                } else if live > 0 {
                    healthy.append((idx, ep, isExcluded, isPreferred, adjustedMs(live)))
                } else {
                    let med = res.median.flatMap { $0 > 0 ? Int($0) : nil } ?? Int.max
                    healthy.append((idx, ep, isExcluded, isPreferred, adjustedMs(med)))
                }
            } else {
                let med = res.median.flatMap { $0 > 0 ? Int($0) : nil } ?? Int.max
                healthy.append((idx, ep, isExcluded, isPreferred, adjustedMs(med)))
            }
        }
        healthy.sort { lhs, rhs in
            if lhs.excluded != rhs.excluded { return !lhs.excluded }
            if lhs.preferred != rhs.preferred { return lhs.preferred }
            if lhs.effMs != rhs.effMs { return lhs.effMs < rhs.effMs }
            return lhs.idx < rhs.idx
        }
        return healthy.map(\.ep) + failed
    }
}

enum CachedTunnelTarget {
    /// A cache must match the running network snapshot; queued MTU/DNS changes stay queued.
    static func load(kind: WARPProtocol, running: UserSettings, latest: UserSettings,
        accounts: any AccountStoring, caches: any NodeCacheStoring, now: Date = Date()) throws -> NodeCache? {
        let settings = running.forProtocol(kind).withCachePolicy(from: latest)
        guard settings.addressFamily == running.addressFamily,
              let account = try accounts.load(kind), let cache = try caches.load(for: settings),
              cache.isValid(for: account, now: now, family: settings.addressFamily, settings: settings) else { return nil }
        return cache
    }
}

extension UserSettings {
    func forProtocol(_ kind: WARPProtocol) -> Self { var value = self; value.tunnelProtocol = kind; return value }
}

/// Equal dual-primary tunnel target representation (Cloudflare WG/AWG vs GLaDOS AnyTLS).
enum TunnelTarget: Codable, Equatable, Sendable {
    case cloudflare(endpoint: WARPEndpoint, accountID: String?)
    case glados(nodeID: String, nodeName: String, server: String, port: Int)

    var endpointID: String {
        switch self {
        case .cloudflare(let endpoint, _):
            return endpoint.id
        case .glados(let nodeID, let nodeName, _, _):
            let label = nodeName.isEmpty ? nodeID : nodeName
            return "glados:\(label)"
        }
    }

    var isGLaDOS: Bool {
        if case .glados = self { return true }
        return false
    }

}

/// Atomic file write using temp file + fsync + POSIX rename for cross-process crash safety.
enum AtomicFileWriter {
    static func write(_ data: Data, to destination: URL) throws {
        let dir = destination.deletingLastPathComponent()
        if !FileManager.default.fileExists(atPath: dir.path) {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        }
        let tmp = dir.appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).tmp")
        try data.write(to: tmp, options: [.completeFileProtectionUntilFirstUserAuthentication])
        let fd = open(tmp.path, O_RDONLY)
        guard fd >= 0 else {
            let err = errno
            try? FileManager.default.removeItem(at: tmp)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        if fsync(fd) != 0 {
            let err = errno
            close(fd)
            try? FileManager.default.removeItem(at: tmp)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        close(fd)
        if Darwin.rename(tmp.path, destination.path) != 0 {
            let err = errno
            try? FileManager.default.removeItem(at: tmp)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        let dirFD = open(dir.path, O_RDONLY)
        if dirFD >= 0 {
            _ = fsync(dirFD)
            close(dirFD)
        }
    }
}

struct ActiveTunnelState: Codable, Equatable, Sendable {
    let sessionID: UUID
    let startedAt: Date
    let endpoint: WARPEndpoint
    var settings: UserSettings
    let automatic: Bool
    var revision: Int = 0
    var lastRequestID: UUID? = nil
    var tunOpenCount: Int = 1
    var routingRevision: String? = nil
    var gladosNodeID: String? = nil
    var gladosNodeName: String? = nil
    var gladosServer: String? = nil
    var gladosPort: Int? = nil
    var target: TunnelTarget? = nil

    enum CodingKeys: String, CodingKey {
        case sessionID, startedAt, endpoint, settings, automatic
        case revision, lastRequestID, tunOpenCount, routingRevision
        case gladosNodeID, gladosNodeName, gladosServer, gladosPort, target
    }

    init(
        sessionID: UUID,
        startedAt: Date,
        endpoint: WARPEndpoint,
        settings: UserSettings,
        automatic: Bool,
        revision: Int = 0,
        lastRequestID: UUID? = nil,
        tunOpenCount: Int = 1,
        routingRevision: String? = nil,
        gladosNodeID: String? = nil,
        gladosNodeName: String? = nil,
        gladosServer: String? = nil,
        gladosPort: Int? = nil,
        target: TunnelTarget? = nil
    ) {
        self.sessionID = sessionID
        self.startedAt = startedAt
        self.endpoint = endpoint
        self.settings = settings
        self.automatic = automatic
        self.revision = revision
        self.lastRequestID = lastRequestID
        self.tunOpenCount = tunOpenCount
        self.routingRevision = routingRevision
        self.gladosNodeID = gladosNodeID
        self.gladosNodeName = gladosNodeName
        self.gladosServer = gladosServer
        self.gladosPort = gladosPort
        if let target {
            self.target = target
        } else if let gid = gladosNodeID, !gid.isEmpty {
            self.target = .glados(
                nodeID: gid,
                nodeName: gladosNodeName ?? gid,
                server: gladosServer ?? "",
                port: gladosPort ?? 443
            )
        } else {
            self.target = .cloudflare(endpoint: endpoint, accountID: nil)
        }
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        sessionID = try c.decode(UUID.self, forKey: .sessionID)
        startedAt = try c.decode(Date.self, forKey: .startedAt)
        endpoint = try c.decode(WARPEndpoint.self, forKey: .endpoint)
        settings = try c.decode(UserSettings.self, forKey: .settings)
        automatic = try c.decode(Bool.self, forKey: .automatic)
        revision = try c.decodeIfPresent(Int.self, forKey: .revision) ?? 0
        lastRequestID = try c.decodeIfPresent(UUID.self, forKey: .lastRequestID)
        tunOpenCount = try c.decodeIfPresent(Int.self, forKey: .tunOpenCount) ?? 1
        routingRevision = try c.decodeIfPresent(String.self, forKey: .routingRevision)
        gladosNodeID = try c.decodeIfPresent(String.self, forKey: .gladosNodeID)
        gladosNodeName = try c.decodeIfPresent(String.self, forKey: .gladosNodeName)
        gladosServer = try c.decodeIfPresent(String.self, forKey: .gladosServer)
        gladosPort = try c.decodeIfPresent(Int.self, forKey: .gladosPort)
        if let decodedTarget = try c.decodeIfPresent(TunnelTarget.self, forKey: .target) {
            target = decodedTarget
        } else if let gid = gladosNodeID, !gid.isEmpty {
            target = .glados(
                nodeID: gid,
                nodeName: gladosNodeName ?? gid,
                server: gladosServer ?? "",
                port: gladosPort ?? 443
            )
        } else {
            target = .cloudflare(endpoint: endpoint, accountID: nil)
        }
    }

    var effectiveEndpointID: String {
        if let target { return target.endpointID }
        if let gid = gladosNodeID, !gid.isEmpty {
            return "glados:\(gladosNodeName ?? gid)"
        }
        return endpoint.id
    }

    var isRunningGLaDOS: Bool {
        if let target { return target.isGLaDOS }
        return gladosNodeID != nil
    }

    func selecting(_ endpoint: WARPEndpoint, automatic: Bool, requestID: UUID, settings: UserSettings) -> Self {
        var next = Self(
            sessionID: sessionID,
            startedAt: startedAt,
            endpoint: endpoint,
            settings: settings,
            automatic: automatic,
            target: .cloudflare(endpoint: endpoint, accountID: nil)
        )
        next.revision = revision + 1; next.lastRequestID = requestID; next.tunOpenCount = tunOpenCount
        next.routingRevision = routingRevision
        return next
    }

    func selectingGLaDOS(_ node: AnyTLSNode, requestID: UUID, settings: UserSettings) -> Self {
        var next = Self(
            sessionID: sessionID,
            startedAt: startedAt,
            endpoint: endpoint,
            settings: settings,
            automatic: false,
            gladosNodeID: node.id,
            gladosNodeName: node.localizedDisplayName,
            gladosServer: node.server,
            gladosPort: node.port,
            target: .glados(nodeID: node.id, nodeName: node.localizedDisplayName, server: node.server, port: node.port)
        )
        next.revision = revision + 1
        next.lastRequestID = requestID
        next.tunOpenCount = tunOpenCount
        next.routingRevision = routingRevision
        return next
    }
}

struct ActiveTunnelStore {
    var root: URL?
    private func url() throws -> URL { try (root ?? WARPConfiguration.container()).appendingPathComponent("active-tunnel.json") }
    private func lockURL() throws -> URL { try (root ?? WARPConfiguration.container()).appendingPathComponent(".active-tunnel.lock") }
    func load() throws -> ActiveTunnelState? {
        let url = try url()
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try JSONDecoder().decode(ActiveTunnelState.self, from: Data(contentsOf: url))
    }
    func save(_ value: ActiveTunnelState) throws {
        try CrossProcessFileLock.withLock(at: try lockURL()) {
            let data = try JSONEncoder().encode(value)
            try AtomicFileWriter.write(data, to: try url())
        }
    }
    func remove(sessionID: UUID) throws {
        try CrossProcessFileLock.withLock(at: try lockURL()) {
            guard try load()?.sessionID == sessionID else { return }
            try FileManager.default.removeItem(at: url())
        }
    }
}

/// Control plane commands transmitted over App Group file + dynamic Darwin notification.
enum TunnelControlCommand: Codable, Equatable, Sendable {
    case reloadOutbounds
    case switchAnyTLS(nodeID: String)
    case reloadRules
    case updateQUICPolicy(UserSettings.AnyTLSQUICPolicy)
}

struct TunnelControlEnvelope: Codable, Equatable, Sendable {
    let seq: UInt64
    let timestamp: Date
    let command: TunnelControlCommand
}

struct TunnelControlAck: Codable, Equatable, Sendable {
    let seq: UInt64
    let success: Bool
    let error: String?
    let completedAt: Date
}

/// Dynamic AppIdentity-based cross-process control channel between Main App and PacketTunnel.
final class TunnelControlChannel: @unchecked Sendable {
    static let shared = TunnelControlChannel()
    private let lock = NSLock()
    let rootOverride: URL?

    init(root: URL? = nil) {
        self.rootOverride = root
    }

    static var darwinNotificationName: String {
        AppIdentity.controlNotificationName
    }

    private func containerURL() throws -> URL {
        if let rootOverride { return rootOverride }
        return try WARPConfiguration.container()
    }

    private func controlURL() throws -> URL {
        try containerURL().appendingPathComponent("tunnel_control.json")
    }

    private func ackURL() throws -> URL {
        try containerURL().appendingPathComponent("tunnel_control_ack.json")
    }

    private func lockURL() throws -> URL {
        try containerURL().appendingPathComponent(".tunnel_control.lock")
    }

    private static func decodeEnvelopes(from data: Data) -> [TunnelControlEnvelope] {
        let decoder = JSONDecoder()
        if let list = try? decoder.decode([TunnelControlEnvelope].self, from: data) {
            return list
        }
        if let single = try? decoder.decode(TunnelControlEnvelope.self, from: data) {
            return [single]
        }
        return []
    }

    @discardableResult
    func send(_ command: TunnelControlCommand, postDarwinNotification: Bool = true) throws -> TunnelControlEnvelope {
        lock.lock(); defer { lock.unlock() }
        let envelope: TunnelControlEnvelope = try CrossProcessFileLock.withLock(at: try lockURL()) {
            let cURL = try controlURL()
            var envelopes: [TunnelControlEnvelope] = (try? Data(contentsOf: cURL)).map(Self.decodeEnvelopes(from:)) ?? []
            let prevSeq = envelopes.map(\.seq).max() ?? 0
            let next = TunnelControlEnvelope(seq: prevSeq &+ 1, timestamp: Date(), command: command)
            envelopes.append(next)
            if envelopes.count > 16 {
                envelopes = Array(envelopes.suffix(16))
            }
            try AtomicFileWriter.write(try JSONEncoder().encode(envelopes), to: cURL)
            return next
        }
        if postDarwinNotification {
            let center = CFNotificationCenterGetDarwinNotifyCenter()
            let name = CFNotificationName(Self.darwinNotificationName as CFString)
            CFNotificationCenterPostNotification(center, name, nil, nil, true)
        }
        return envelope
    }

    func loadLatestEnvelope() -> TunnelControlEnvelope? {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? controlURL(),
              let data = try? Data(contentsOf: url) else { return nil }
        return Self.decodeEnvelopes(from: data).max(by: { $0.seq < $1.seq })
    }

    func loadPendingEnvelopes(after seq: UInt64) -> [TunnelControlEnvelope] {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? controlURL(),
              let data = try? Data(contentsOf: url) else { return [] }
        return Self.decodeEnvelopes(from: data)
            .filter { $0.seq > seq }
            .sorted { $0.seq < $1.seq }
    }

    private static func decodeAcks(from data: Data) -> [TunnelControlAck] {
        let decoder = JSONDecoder()
        if let list = try? decoder.decode([TunnelControlAck].self, from: data) {
            return list
        }
        if let single = try? decoder.decode(TunnelControlAck.self, from: data) {
            return [single]
        }
        return []
    }

    func writeAck(_ ack: TunnelControlAck) {
        lock.lock(); defer { lock.unlock() }
        guard let lURL = try? lockURL(), let aURL = try? ackURL() else { return }
        CrossProcessFileLock.withLock(at: lURL) {
            var acks: [TunnelControlAck] = (try? Data(contentsOf: aURL)).map(Self.decodeAcks(from:)) ?? []
            acks.removeAll { $0.seq == ack.seq }
            acks.append(ack)
            if acks.count > 16 {
                acks = Array(acks.suffix(16))
            }
            if let data = try? JSONEncoder().encode(acks) {
                try? AtomicFileWriter.write(data, to: aURL)
            }
        }
    }

    func loadAck(forSeq seq: UInt64) -> TunnelControlAck? {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? ackURL(),
              let data = try? Data(contentsOf: url) else { return nil }
        return Self.decodeAcks(from: data).last { $0.seq == seq }
    }

    func waitForAck(seq: UInt64, timeout: TimeInterval = 1.5) async -> TunnelControlAck? {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(max(0, timeout)))
        while clock.now < deadline {
            if Task.isCancelled { return nil }
            if let ack = loadAck(forSeq: seq) { return ack }
            do {
                try await Task.sleep(for: .milliseconds(40))
            } catch {
                return nil
            }
        }
        return Task.isCancelled ? nil : loadAck(forSeq: seq)
    }

    func clear() {
        lock.lock(); defer { lock.unlock() }
        let removeFiles = {
            if let u = try? self.controlURL() { try? FileManager.default.removeItem(at: u) }
            if let u = try? self.ackURL() { try? FileManager.default.removeItem(at: u) }
        }
        if let lURL = try? lockURL() {
            CrossProcessFileLock.withLock(at: lURL, removeFiles)
        } else {
            removeFiles()
        }
    }
}

struct TunnelSwitchRequest: Codable, Sendable {
    struct RoutingUpdate: Codable, Sendable {
        let preferences: RoutingPreferences
        let revision: String?
    }
    let id: UUID
    let sessionID: UUID
    let expectedRevision: Int
    let endpoint: WARPEndpoint
    let automatic: Bool
    var measurementCacheCreatedAt: Date? = nil
    var routing: RoutingUpdate? = nil
    var failedEndpointIDs: [String]? = nil

    func usesMeasurementCache(_ cache: NodeCache, runningCache: NodeCache?, account: WARPAccount, current: ActiveTunnelState) -> Bool {
        // A live measurement may recheck expired nodes from the cache used by this tunnel.
        measurementCacheCreatedAt == cache.createdAt && runningCache == cache
            && endpoint.kind == current.endpoint.kind
            && cache.canExport(for: account, family: current.settings.addressFamily)
    }
    func isConfirmed(by state: ActiveTunnelState) -> Bool {
        state.sessionID == sessionID && state.lastRequestID == id && state.revision > expectedRevision
            && state.endpoint == endpoint && state.automatic == automatic
            && endpoint.matches(state.settings)
            && (routing.map { $0.preferences == state.settings.routing && $0.revision == state.routingRevision } ?? true)
    }
    /// True when a pure routing-reload request has already been satisfied by a newer revision
    /// on the same tunnel session (e.g. background disk sync applied the update first).
    func isRoutingAlreadyConverged(by state: ActiveTunnelState) -> Bool {
        guard let routing else { return false }
        return state.sessionID == sessionID
            && state.revision > expectedRevision
            && state.endpoint == endpoint
            && state.automatic == automatic
            && endpoint.matches(state.settings)
            && state.settings.routing == routing.preferences
            && state.routingRevision == routing.revision
    }
    func validate(current: ActiveTunnelState) throws {
        guard sessionID == current.sessionID, endpoint.isValid, endpoint.family == current.settings.addressFamily,
              expectedRevision == current.revision || current.lastRequestID == id else {
            throw WARPError.message("隧道状态已变化，请重试切换。")
        }
        if current.lastRequestID == id, current.endpoint != endpoint || current.automatic != automatic {
            throw WARPError.message("切换请求与已完成的请求不一致。")
        }
        if let routing {
            guard endpoint == current.endpoint, automatic == current.automatic,
                  routing.revision.map(RoutingManifest.isDigest) ?? true,
                  routing.preferences.mode == .split || routing.revision == nil,
                  current.lastRequestID != id || isConfirmed(by: current) else {
                throw WARPError.message("无效的路由切换请求。")
            }
        }
    }
}

struct TunnelSwitchReply: Codable, Sendable {
    let requestID: UUID
    let success: Bool
    let state: ActiveTunnelState?
    let error: String?
}

/// App Group file-based hot-switch command channel.
/// Provides a reliable fallback when `NETunnelProviderSession.sendProviderMessage` returns nil under self-signing.
final class TunnelSwitchCommandStore: @unchecked Sendable {
    static let shared = TunnelSwitchCommandStore()
    private let lock = NSLock()
    private static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]

    func switchDirectoryURL() throws -> URL {
        let dir = try WARPConfiguration.container().appendingPathComponent("ipc-switch", isDirectory: true)
        if !FileManager.default.fileExists(atPath: dir.path) {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        }
        return dir
    }

    private func requestURL() throws -> URL {
        try switchDirectoryURL().appendingPathComponent("switch-request.json")
    }

    private func replyURL() throws -> URL {
        try switchDirectoryURL().appendingPathComponent("switch-reply.json")
    }

    private func lockURL() throws -> URL {
        try switchDirectoryURL().appendingPathComponent(".switch-ipc.lock")
    }

    func writeRequest(_ request: TunnelSwitchRequest) throws {
        lock.lock(); defer { lock.unlock() }
        try CrossProcessFileLock.withLock(at: try lockURL()) {
            let data = try JSONEncoder().encode(request)
            try data.write(to: requestURL(), options: Self.writeOptions)
        }
    }

    func loadRequest() -> TunnelSwitchRequest? {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? requestURL(),
              FileManager.default.fileExists(atPath: url.path),
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(TunnelSwitchRequest.self, from: data)
    }

    func removeRequest(id: UUID) {
        lock.lock(); defer { lock.unlock() }
        guard let lurl = try? lockURL() else { return }
        CrossProcessFileLock.withLock(at: lurl) {
            guard let url = try? requestURL(),
                  let data = try? Data(contentsOf: url),
                  let existing = try? JSONDecoder().decode(TunnelSwitchRequest.self, from: data),
                  existing.id == id else { return }
            try? FileManager.default.removeItem(at: url)
        }
    }

    func writeReply(_ reply: TunnelSwitchReply) {
        lock.lock(); defer { lock.unlock() }
        guard let lurl = try? lockURL() else { return }
        CrossProcessFileLock.withLock(at: lurl) {
            guard let url = try? replyURL(),
                  let data = try? JSONEncoder().encode(reply) else { return }
            try? data.write(to: url, options: Self.writeOptions)
        }
    }

    func loadReply(for requestID: UUID) -> TunnelSwitchReply? {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? replyURL(),
              let data = try? Data(contentsOf: url),
              let reply = try? JSONDecoder().decode(TunnelSwitchReply.self, from: data),
              reply.requestID == requestID else { return nil }
        return reply
    }

    func clearAll() {
        lock.lock(); defer { lock.unlock() }
        let removeFiles = {
            if let u = try? self.requestURL() { try? FileManager.default.removeItem(at: u) }
            if let u = try? self.replyURL() { try? FileManager.default.removeItem(at: u) }
        }
        if let lurl = try? lockURL() {
            CrossProcessFileLock.withLock(at: lurl, removeFiles)
        } else {
            removeFiles()
        }
    }
}

struct TunnelReloadFailure: LocalizedError {
    let message: LocalizedText
    let mayHaveChangedCore: Bool
    var errorDescription: String? { message.localized() }
}
struct TunnelSwitchFailure: LocalizedError {
    let message: LocalizedText
    let restored: Bool
    var errorDescription: String? { message.localized() }
}

/// A failed pre-commit reload keeps the old core; partial commits and later errors require rollback.
/// Called on the provider's serial queue. It never creates or stops a system VPN session.
struct TunnelSwitchTransaction {
    var installUnionRoutes: () throws -> Void
    var closeConnections: () -> Void
    var reloadTarget: () throws -> Void
    var installTargetRoutes: () throws -> Void
    var saveTarget: () throws -> Void
    var reloadPrevious: () throws -> Void
    var installPreviousRoutes: () throws -> Void
    var savePrevious: () throws -> Void

    func perform() throws {
        var changedCore = false, attemptedSave = false
        do {
            try installUnionRoutes()
            closeConnections()
            do { try reloadTarget(); changedCore = true }
            catch { changedCore = (error as? TunnelReloadFailure)?.mayHaveChangedCore ?? true; throw error }
            closeConnections()
            try installTargetRoutes()
            attemptedSave = true
            try saveTarget()
        } catch {
            do {
                if changedCore { closeConnections() }
                try installPreviousRoutes()
                if changedCore { try reloadPrevious() }
                if attemptedSave { try savePrevious() }
            } catch {
                throw TunnelSwitchFailure(message: "热切换失败且无法恢复原隧道，VPN 已停止，请手动重新连接。", restored: false)
            }
            throw TunnelSwitchFailure(message: "热切换失败，已保留原节点：\(error.localizedDescription)", restored: true)
        }
    }

    func performAsync(
        installUnionRoutesAsync: @escaping (@escaping (Error?) -> Void) -> Void,
        installTargetRoutesAsync: @escaping (@escaping (Error?) -> Void) -> Void,
        installPreviousRoutesAsync: @escaping (@escaping (Error?) -> Void) -> Void,
        completion: @escaping (Error?) -> Void
    ) {
        struct TxState: Sendable {
            var changedCore = false
            var attemptedSave = false
        }
        let stateBox = OSAllocatedUnfairLock(initialState: TxState())

        func rollback(for cause: Error) {
            let snap = stateBox.withLock { $0 }
            if snap.changedCore {
                closeConnections()
            }
            installPreviousRoutesAsync { restoreErr in
                if restoreErr != nil {
                    completion(TunnelSwitchFailure(message: "热切换失败且无法恢复原隧道，VPN 已停止，请手动重新连接。", restored: false))
                    return
                }
                var reloadErr: Error?
                if snap.changedCore {
                    do {
                        try reloadPrevious()
                    } catch {
                        reloadErr = error
                    }
                }
                if snap.attemptedSave {
                    do {
                        try savePrevious()
                    } catch {
                        completion(TunnelSwitchFailure(message: "热切换失败且无法恢复原隧道，VPN 已停止，请手动重新连接。", restored: false))
                        return
                    }
                }
                if let reloadErr {
                    completion(TunnelSwitchFailure(message: "热切换失败且原核心未能重载：\(reloadErr.localizedDescription)", restored: false))
                } else {
                    completion(TunnelSwitchFailure(message: "热切换失败，已保留原节点：\(cause.localizedDescription)", restored: true))
                }
            }
        }

        installUnionRoutesAsync { unionErr in
            if let unionErr {
                rollback(for: unionErr)
                return
            }
            closeConnections()
            do {
                try reloadTarget()
                stateBox.withLock { $0.changedCore = true }
            } catch {
                let maybeChanged = (error as? TunnelReloadFailure)?.mayHaveChangedCore ?? true
                stateBox.withLock { $0.changedCore = maybeChanged }
                rollback(for: error)
                return
            }
            closeConnections()
            installTargetRoutesAsync { targetErr in
                if let targetErr {
                    rollback(for: targetErr)
                    return
                }
                stateBox.withLock { $0.attemptedSave = true }
                do {
                    try saveTarget()
                    completion(nil)
                } catch {
                    rollback(for: error)
                }
            }
        }
    }
}

/// Tracks endpoints/nodes that recently failed or blackholed with exponential backoff (5m -> 15m -> 1h -> 4h)
/// and failure-count-aware rotation so failover explores all healthy backups before revisiting degraded endpoints.
struct WatchdogFailedEndpointTable: Sendable {
    static let defaultTTL: TimeInterval = 600
    static let backoffSchedule: [TimeInterval] = [300, 900, 3_600, 14_400]
    let ttl: TimeInterval
    let useExponentialBackoff: Bool
    private(set) var entries: [String: TimeInterval] = [:]
    private(set) var failureCounts: [String: Int] = [:]
    private(set) var lastFailureAt: [String: TimeInterval] = [:]

    init(ttl: TimeInterval = Self.defaultTTL, useExponentialBackoff: Bool = false) {
        self.ttl = ttl
        self.useExponentialBackoff = useExponentialBackoff
    }

    func cooldown(for id: String) -> TimeInterval {
        guard useExponentialBackoff else { return ttl }
        let count = failureCounts[id] ?? 1
        let idx = min(max(0, count - 1), Self.backoffSchedule.count - 1)
        return min(ttl, Self.backoffSchedule[idx])
    }

    mutating func pruneExpired(now: TimeInterval) {
        entries = entries.filter { id, ts in
            abs(now - ts) < cooldown(for: id)
        }
        let decayWindow = max(ttl * 2, 14_400)
        lastFailureAt = lastFailureAt.filter { _, ts in
            abs(now - ts) < decayWindow
        }
        failureCounts = failureCounts.filter { id, _ in
            entries[id] != nil || lastFailureAt[id] != nil
        }
    }

    mutating func markFailed(_ endpointIDs: [String], now: TimeInterval, excluding excludedID: String? = nil) {
        pruneExpired(now: now)
        for id in endpointIDs where !id.isEmpty && id != excludedID {
            entries[id] = now
            lastFailureAt[id] = now
            failureCounts[id] = (failureCounts[id] ?? 0) + 1
        }
    }

    mutating func touchFailed(_ endpointID: String, now: TimeInterval) {
        guard !endpointID.isEmpty else { return }
        entries[endpointID] = now
        lastFailureAt[endpointID] = now
    }

    /// Counts distinct endpoints of `protocolKind` that have failed within the active cooldown/TTL window
    /// (optionally including `currentEndpointID` that is failing right now) to drive `pref=auto`
    /// cross-protocol escape from plain `wg` to obfuscated `awg`.
    func recentFailedEndpointCount(
        for protocolKind: WARPProtocol,
        including currentEndpointID: String? = nil,
        now: TimeInterval
    ) -> Int {
        let prefix = "\(protocolKind.rawValue):"
        var ids = Set<String>()
        for (id, ts) in entries where id.hasPrefix(prefix) && abs(now - ts) < cooldown(for: id) {
            ids.insert(id)
        }
        for (id, ts) in lastFailureAt where id.hasPrefix(prefix) && abs(now - ts) < ttl {
            ids.insert(id)
        }
        if let cur = currentEndpointID, cur.hasPrefix(prefix) {
            ids.insert(cur)
        }
        return ids.count
    }

    mutating func clear(_ endpointID: String) {
        entries.removeValue(forKey: endpointID)
        failureCounts.removeValue(forKey: endpointID)
        lastFailureAt.removeValue(forKey: endpointID)
    }

    mutating func reset() {
        entries.removeAll(keepingCapacity: false)
        failureCounts.removeAll(keepingCapacity: false)
        lastFailureAt.removeAll(keepingCapacity: false)
    }

    func isCoolingDown(_ endpointID: String, now: TimeInterval) -> Bool {
        guard let ts = entries[endpointID] else { return false }
        return abs(now - ts) < cooldown(for: endpointID)
    }

    func activeIDs(now: TimeInterval, excluding excludedID: String? = nil) -> [String] {
        entries.compactMap { id, ts in
            guard abs(now - ts) < cooldown(for: id), id != excludedID else { return nil }
            return id
        }
    }

    mutating func selectFailoverCandidate(
        in endpoints: [WARPEndpoint],
        current: WARPEndpoint,
        preferences: UserSettings,
        now: TimeInterval
    ) -> WARPEndpoint? {
        let currentID = current.id
        pruneExpired(now: now)
        entries[currentID] = now
        lastFailureAt[currentID] = now
        failureCounts[currentID] = (failureCounts[currentID] ?? 0) + 1
        var candidates = endpoints.filter {
            $0.id != currentID && $0.matches(preferences) && entries[$0.id] == nil
        }
        if candidates.isEmpty {
            entries = [currentID: now]
            failureCounts = failureCounts[currentID].map { [currentID: $0] } ?? [:]
            lastFailureAt = [currentID: now]
            candidates = endpoints.filter { $0.id != currentID && $0.matches(preferences) }
        }
        // Rank candidates by:
        // 1) fewest recent failures (eliminates #1 <-> #2 ping-pong when an earlier cooldown expires),
        // 2) different /24 (or IPv6 /48) subnet to immediately escape single-subnet ISP throttling,
        // 3) different UDP port to bypass per-port QoS,
        // 4) original cache quality order as tie-breaker.
        let currentSubnet = current.subnetDiversityKey
        return candidates.enumerated().min { lhs, rhs in
            let lFails = failureCounts[lhs.element.id] ?? 0
            let rFails = failureCounts[rhs.element.id] ?? 0
            if lFails != rFails { return lFails < rFails }
            let lDiffSubnet = lhs.element.subnetDiversityKey != currentSubnet
            let rDiffSubnet = rhs.element.subnetDiversityKey != currentSubnet
            if lDiffSubnet != rDiffSubnet { return lDiffSubnet }
            let lDiffPort = lhs.element.port != current.port
            let rDiffPort = rhs.element.port != current.port
            if lDiffPort != rDiffPort { return lDiffPort }
            return lhs.offset < rhs.offset
        }?.element
    }

    /// Selects the best AnyTLS failover candidate without mutating cooldown state for `currentID`,
    /// so callers can commit `markFailed([currentID], ...)` only after the switch actually succeeds.
    func peekFailoverAnyTLSNode(
        in nodes: [AnyTLSNode],
        currentID: String,
        latencies: [String: Int],
        now: TimeInterval
    ) -> (node: AnyTLSNode, exhaustedHealthyPool: Bool)? {
        let isCoolingDown: (String) -> Bool = { id in
            guard let ts = entries[id] else { return false }
            return abs(now - ts) < cooldown(for: id)
        }
        let healthy = nodes.filter { $0.id != currentID && !isCoolingDown($0.id) }
        let pool = healthy.isEmpty ? nodes.filter { $0.id != currentID } : healthy
        guard let best = pool.min(by: { lhs, rhs in
            let lFails = failureCounts[lhs.id] ?? 0
            let rFails = failureCounts[rhs.id] ?? 0
            if lFails != rFails { return lFails < rFails }
            let lLat = latencies[lhs.id].flatMap { $0 > 0 ? $0 : nil } ?? Int.max
            let rLat = latencies[rhs.id].flatMap { $0 > 0 ? $0 : nil } ?? Int.max
            if lLat != rLat { return lLat < rLat }
            return lhs.id < rhs.id
        }) else {
            return nil
        }
        return (best, healthy.isEmpty)
    }

    mutating func selectFailoverAnyTLSNode(
        in nodes: [AnyTLSNode],
        currentID: String,
        latencies: [String: Int],
        now: TimeInterval
    ) -> AnyTLSNode? {
        pruneExpired(now: now)
        entries[currentID] = now
        lastFailureAt[currentID] = now
        failureCounts[currentID] = (failureCounts[currentID] ?? 0) + 1
        var candidates = nodes.filter { $0.id != currentID && entries[$0.id] == nil }
        if candidates.isEmpty {
            entries = [currentID: now]
            failureCounts = failureCounts[currentID].map { [currentID: $0] } ?? [:]
            lastFailureAt = [currentID: now]
            candidates = nodes.filter { $0.id != currentID }
        }
        return candidates.min { lhs, rhs in
            let lLat = latencies[lhs.id].flatMap { $0 > 0 ? $0 : nil } ?? Int.max
            let rLat = latencies[rhs.id].flatMap { $0 > 0 ? $0 : nil } ?? Int.max
            if lLat != rLat { return lLat < rLat }
            return lhs.id < rhs.id
        }
    }
}


// MARK: - M4 Runtime Telemetry (Per-Outbound AnyTLS Metrics + 3-Tier RSS Watermark)

struct AnyTLSOutboundMetrics: Codable, Equatable, Identifiable, Sendable {
    let outboundID: UInt16
    let label: String
    let activeTLSSessions: Int
    let activeMuxStreams: Int
    let activeUoTNAT: UInt64
    let icmp443Rejects: UInt64
    let uotTxPackets: UInt64
    let uotRxPackets: UInt64
    let breakerState: String
    let uotDowngradeState: String
    let lastHandshakeMs: UInt64?
    let handshakesTotal: UInt64?
    let handshakeFailures: UInt64?

    var id: UInt16 { outboundID }

    enum CodingKeys: String, CodingKey {
        case outboundID = "outbound_id"
        case label
        case activeTLSSessions = "active_tls_sessions"
        case activeMuxStreams = "active_mux_streams"
        case activeUoTNAT = "active_uot_nat"
        case icmp443Rejects = "icmp443_rejects"
        case uotTxPackets = "uot_tx_packets"
        case uotRxPackets = "uot_rx_packets"
        case breakerState = "breaker_state"
        case uotDowngradeState = "uot_downgrade_state"
        case lastHandshakeMs = "last_handshake_ms"
        case handshakesTotal = "handshakes_total"
        case handshakeFailures = "handshake_failures"
    }
}

struct TunnelRuntimeTelemetry: Codable, Equatable, Sendable {
    enum MemoryTier: String, Sendable {
        case normal   // < 26 MiB
        case elevated // 26..<32 MiB
        case critical // >= 32 MiB
    }

    let updatedAt: Date
    let rssMiB: Double
    let endpointLabel: String
    let anytlsOutbounds: [AnyTLSOutboundMetrics]
    let sessionID: UUID?
    let proxyRxPackets: UInt64?
    let lastRxAgeMs: UInt64?
    let txStalled: Bool?
    let isNetworkSuspended: Bool?
    let isEngineSleeping: Bool?
    let todayTrafficBytes: UInt64?
    let todayRxBytes: UInt64?
    let todayTxBytes: UInt64?
    let totalTrafficBytes: UInt64?

    init(
        updatedAt: Date,
        rssMiB: Double,
        endpointLabel: String,
        anytlsOutbounds: [AnyTLSOutboundMetrics],
        sessionID: UUID? = nil,
        proxyRxPackets: UInt64? = nil,
        lastRxAgeMs: UInt64? = nil,
        txStalled: Bool? = nil,
        isNetworkSuspended: Bool? = nil,
        isEngineSleeping: Bool? = nil,
        todayTrafficBytes: UInt64? = nil,
        todayRxBytes: UInt64? = nil,
        todayTxBytes: UInt64? = nil,
        totalTrafficBytes: UInt64? = nil
    ) {
        self.updatedAt = updatedAt
        self.rssMiB = rssMiB
        self.endpointLabel = endpointLabel
        self.anytlsOutbounds = anytlsOutbounds
        self.sessionID = sessionID
        self.proxyRxPackets = proxyRxPackets
        self.lastRxAgeMs = lastRxAgeMs
        self.txStalled = txStalled
        self.isNetworkSuspended = isNetworkSuspended
        self.isEngineSleeping = isEngineSleeping
        self.todayTrafficBytes = todayTrafficBytes
        self.todayRxBytes = todayRxBytes
        self.todayTxBytes = todayTxBytes
        self.totalTrafficBytes = totalTrafficBytes
    }

    /// Converts a fresh App Group telemetry snapshot into `RestoredTunnelHealth` for cold-start fast-path
    /// when `NETunnelProviderSession.sendProviderMessage` returns nil (e.g. p12 self-signed builds).
    func restoredHealth(for expectedSessionID: UUID?, now: Date = Date()) -> RestoredTunnelHealth? {
        guard let sid = sessionID else { return nil }
        if let expectedSessionID, sid != expectedSessionID { return nil }
        guard let proxyRxPackets,
              let lastRxAgeMs,
              let txStalled,
              let isNetworkSuspended,
              let isEngineSleeping else {
            return nil
        }
        let elapsed = now.timeIntervalSince(updatedAt)
        guard elapsed.isFinite, elapsed >= -5.0, elapsed <= 60.0 else { return nil }
        let elapsedMs = UInt64(max(0.0, elapsed) * 1000.0)
        let (sum, overflow) = lastRxAgeMs.addingReportingOverflow(elapsedMs)
        let effectiveRxAgeMs = overflow ? UInt64.max : sum
        return RestoredTunnelHealth(
            proxyRxPackets: proxyRxPackets,
            lastRxAgeMs: effectiveRxAgeMs,
            txStalled: txStalled,
            isNetworkSuspended: isNetworkSuspended,
            isEngineSleeping: isEngineSleeping
        )
    }

    var memoryTier: MemoryTier {
        if rssMiB >= 32.0 { return .critical }
        if rssMiB >= 26.0 { return .elevated }
        return .normal
    }

    var rssFillFraction: Double {
        max(0.0, min(1.0, rssMiB / 50.0))
    }

    var isFresh: Bool {
        abs(Date().timeIntervalSince(updatedAt)) <= 90.0
    }
}

struct TunnelTelemetryStore: Sendable {
    static let shared = TunnelTelemetryStore()
    private let filename = "tunnel-telemetry.json"

    private func fileURL(root: URL?) throws -> URL {
        let dir = try root ?? WARPConfiguration.container()
        return dir.appendingPathComponent(filename)
    }

    func save(_ telemetry: TunnelRuntimeTelemetry, root: URL? = nil) {
        guard let url = try? fileURL(root: root),
              let data = try? JSONEncoder().encode(telemetry) else { return }
        try? AtomicFileWriter.write(data, to: url)
    }

    func load(root: URL? = nil) -> TunnelRuntimeTelemetry? {
        guard let url = try? fileURL(root: root),
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(TunnelRuntimeTelemetry.self, from: data)
    }
}

enum WakeRebindDecision: Equatable, Sendable {
    case rebind(staleRxSeconds: Int?)
    case skipShortSleep
}

enum WakeRebindPolicy {
    static let shortSleepThresholdSeconds: TimeInterval = 45.0
    static let staleRxThresholdSeconds: TimeInterval = 50.0
    static let wakeRebindCooldownSeconds: TimeInterval = 30.0

    /// Decides whether a same-interface wake can safely skip UDP/transport rebind.
    /// Even when each individual sleep is short (< 45s), repeated short wakes can accumulate
    /// beyond router/carrier UDP NAT timeouts (>= 50s without RX); in that case we proactively
    /// rebind unless another wake/watchdog rebind already occurred within the 30s cooldown.
    static func decide(
        reason: String,
        forceRebind: Bool,
        prevIfIndex: UInt32,
        currentIfIndex: UInt32,
        sleepSeconds: TimeInterval,
        nowBootSeconds: TimeInterval,
        lastObservedRxBootSeconds: TimeInterval?,
        lastWakeRebindBootSeconds: TimeInterval
    ) -> WakeRebindDecision {
        let isShortSameIfWake = reason == "wake"
            && !forceRebind
            && prevIfIndex == currentIfIndex
            && currentIfIndex != 0
            && sleepSeconds >= 0
            && sleepSeconds < shortSleepThresholdSeconds
        guard isShortSameIfWake else {
            return .rebind(staleRxSeconds: nil)
        }
        let withinRebindCooldown = lastWakeRebindBootSeconds > 0
            && nowBootSeconds >= lastWakeRebindBootSeconds
            && (nowBootSeconds - lastWakeRebindBootSeconds) < wakeRebindCooldownSeconds
        if withinRebindCooldown {
            return .skipShortSleep
        }
        if let lastRxBoot = lastObservedRxBootSeconds, lastRxBoot > 0, nowBootSeconds >= lastRxBoot {
            let rxIdleSeconds = nowBootSeconds - lastRxBoot
            if rxIdleSeconds >= staleRxThresholdSeconds {
                let staleSec: Int
                if !rxIdleSeconds.isFinite || rxIdleSeconds >= Double(Int.max) {
                    staleSec = Int.max
                } else {
                    staleSec = max(0, Int(rxIdleSeconds.rounded(.down)))
                }
                return .rebind(staleRxSeconds: staleSec)
            }
        }
        return .skipShortSleep
    }
}

enum WatchdogFlappingPolicy {
    /// Burst window: 3rd Stage-1 rebuild within 3 minutes escalates immediately to Stage-2 failover.
    static let shortWindowSeconds: TimeInterval = 180.0
    static let shortWindowMaxPriorRebuilds: Int = 2
    /// Chronic evening-peak window: 4th Stage-1 rebuild within 20 minutes escalates to Stage-2 failover
    /// even when individual stalls are spaced 4–6 minutes apart during peak congestion.
    static let mediumWindowSeconds: TimeInterval = 1_200.0
    static let mediumWindowMaxPriorRebuilds: Int = 3
    /// Slow-chronic degradation window: 4th Stage-1 rebuild within 60 minutes escalates to Stage-2 failover
    /// so nodes stalling every 15–19 minutes overnight do not linger for hours awaiting a total blackhole.
    static let longWindowSeconds: TimeInterval = 3_600.0
    static let longWindowMaxPriorRebuilds: Int = 3

    static func prune(_ uptimes: inout [TimeInterval], now: TimeInterval) {
        guard now.isFinite else { return }
        uptimes.removeAll { ts in
            !ts.isFinite || (now >= ts && (now - ts) > longWindowSeconds)
        }
    }

    static func shouldEscalateToStage2(priorRebuildUptimes: [TimeInterval], now: TimeInterval) -> Bool {
        guard now.isFinite else { return false }
        var shortCount = 0
        var mediumCount = 0
        var longCount = 0
        for ts in priorRebuildUptimes where ts.isFinite {
            let age = now >= ts ? (now - ts) : 0
            if age <= shortWindowSeconds { shortCount += 1 }
            if age <= mediumWindowSeconds { mediumCount += 1 }
            if age <= longWindowSeconds { longCount += 1 }
        }
        return shortCount >= shortWindowMaxPriorRebuilds
            || mediumCount >= mediumWindowMaxPriorRebuilds
            || longCount >= longWindowMaxPriorRebuilds
    }
}

/// Enforces a brief quiet settle window after a cross-tier physical network handover (Wi-Fi <-> Cellular)
/// or offline recovery so transient route/NAT/handshake settling does not trigger premature Stage-1 rebuilds
/// or blame local interface instability on the remote VPN endpoint.
enum WatchdogHandoverGracePolicy {
    static let quietGraceSeconds: TimeInterval = 12.0

    static func isInQuietGrace(handoverUptime: TimeInterval?, now: TimeInterval) -> Bool {
        guard let ts = handoverUptime, ts.isFinite, now.isFinite, now >= ts else { return false }
        return (now - ts) < quietGraceSeconds
    }
}

/// Fast-tracks a single non-penalized UDP socket refresh when an idle WireGuard/AWG tunnel
/// (`lastRxAgeMs >= 60_000`) shows immediate active failure evidence (a fresh proxy DNS timeout
/// or sustained outbound traffic with zero RX for >= 3.0s), eliminating 8-15s NAT-expiry freezes
/// without disrupting healthy idle tunnels or polluting `WatchdogFlappingPolicy`.
enum IdleNATRefreshPolicy {
    static let minIdleRxAgeMS: UInt64 = 60_000
    static let minStallDurationSeconds: TimeInterval = 3.0
    static let minTxPackets: UInt64 = 3
    static let cooldownSeconds: TimeInterval = 30.0

    static func shouldFastRefresh(
        isAnyTLS: Bool,
        alreadyRefreshedForCurrentStall: Bool,
        lastRxAgeMS: UInt64,
        stallDurationSeconds: TimeInterval,
        txDeltaSinceStall: UInt64,
        dnsProxyTimeoutsIncreased: Bool,
        lastRefreshBootTime: TimeInterval,
        nowBootTime: TimeInterval
    ) -> Bool {
        guard !isAnyTLS,
              !alreadyRefreshedForCurrentStall,
              lastRxAgeMS >= minIdleRxAgeMS,
              nowBootTime.isFinite,
              lastRefreshBootTime.isFinite,
              (lastRefreshBootTime <= 0 || (nowBootTime >= lastRefreshBootTime && nowBootTime - lastRefreshBootTime >= cooldownSeconds)) else {
            return false
        }
        if dnsProxyTimeoutsIncreased {
            return true
        }
        return stallDurationSeconds >= minStallDurationSeconds && txDeltaSinceStall >= minTxPackets
    }
}

/// Determines whether optimization triggered by home reselect / personal-account refresh should
/// automatically reconnect VPN upon completion, even when the global `autoConnectAfterOptimization`
/// toggle is disabled (preserving the user's pre-refresh connected state without connecting when idle).
enum ForcedReselectReconnectPolicy {
    static func shouldAutoConnect(wasActiveBeforeReselect: Bool, userAutoConnectSetting: Bool) -> Bool {
        wasActiveBeforeReselect || userAutoConnectSetting
    }
}

enum StallIdleGapPolicy {
    static let maxIdleGapSeconds: TimeInterval = 30.0
    static let maxIdleGapMs: UInt64 = 30_000

    static func shouldResetStaleAnchor(
        nowMs: UInt64,
        lastTxActivityMs: UInt64,
        thresholdMs: UInt64 = maxIdleGapMs
    ) -> Bool {
        guard lastTxActivityMs > 0, nowMs >= lastTxActivityMs else { return false }
        return (nowMs - lastTxActivityMs) > thresholdMs
    }

    static func shouldResetStaleAnchor(
        nowSeconds: TimeInterval,
        lastTxActivitySeconds: TimeInterval,
        thresholdSeconds: TimeInterval = maxIdleGapSeconds
    ) -> Bool {
        guard lastTxActivitySeconds > 0, nowSeconds >= lastTxActivitySeconds else { return false }
        return (nowSeconds - lastTxActivitySeconds) > thresholdSeconds
    }
}

/// Unified, testable proxy-TX stall state machine shared by `RustV4Tunnel.errorStats()`
/// and `RustV4Tunnel.maintenanceStatsSnapshot()`.
/// Clears any stale anchor unconditionally once TX stays silent past `StallIdleGapPolicy.maxIdleGapMs`
/// (matching PacketTunnelProvider's watchdog idle-gap semantics so a finished background burst can
/// never latch `tx_stall` indefinitely while the tunnel is idle).
struct ProxyTxStallTracker: Equatable, Sendable {
    static let minTxDeltaPackets: UInt64 = 8
    static let minStallDurationMs: UInt64 = 15_000

    struct Sample: Equatable, Sendable {
        let isStalled: Bool
        let durationMs: UInt64
    }

    private(set) var lastUptimeMs: UInt64 = 0
    private(set) var lastProxyTx: UInt64 = 0
    private(set) var lastProxyRx: UInt64 = 0
    private(set) var stallSinceMs: UInt64?
    private(set) var lastTxActivityMs: UInt64 = 0
    private(set) var txAtStallStart: UInt64 = 0
    private(set) var needsBaselineResync: Bool = false

    mutating func reset() {
        lastUptimeMs = 0
        lastProxyTx = 0
        lastProxyRx = 0
        stallSinceMs = nil
        lastTxActivityMs = 0
        txAtStallStart = 0
        needsBaselineResync = false
    }

    mutating func markNeedsBaselineResync() {
        stallSinceMs = nil
        lastTxActivityMs = 0
        needsBaselineResync = true
    }

    mutating func update(
        uptimeMs: UInt64,
        proxyTxPkts: UInt64,
        proxyRxPkts: UInt64,
        sleeping: Bool
    ) -> Sample {
        if sleeping {
            lastProxyRx = proxyRxPkts
            lastProxyTx = proxyTxPkts
            stallSinceMs = nil
            lastTxActivityMs = 0
            txAtStallStart = proxyTxPkts
            needsBaselineResync = true
        } else if needsBaselineResync || uptimeMs < lastUptimeMs || proxyRxPkts > lastProxyRx {
            needsBaselineResync = false
            lastProxyRx = proxyRxPkts
            lastProxyTx = proxyTxPkts
            stallSinceMs = nil
            lastTxActivityMs = 0
            txAtStallStart = proxyTxPkts
        } else if proxyTxPkts > lastProxyTx {
            if stallSinceMs == nil
                || StallIdleGapPolicy.shouldResetStaleAnchor(nowMs: uptimeMs, lastTxActivityMs: lastTxActivityMs) {
                stallSinceMs = uptimeMs
                txAtStallStart = lastProxyTx
            }
            lastProxyTx = proxyTxPkts
            lastTxActivityMs = uptimeMs
        } else if stallSinceMs != nil {
            if StallIdleGapPolicy.shouldResetStaleAnchor(nowMs: uptimeMs, lastTxActivityMs: lastTxActivityMs) {
                stallSinceMs = nil
                lastTxActivityMs = 0
                txAtStallStart = proxyTxPkts
            }
        }
        lastUptimeMs = uptimeMs
        let txDelta: UInt64 = proxyTxPkts >= txAtStallStart ? (proxyTxPkts - txAtStallStart) : 0
        let durationMs: UInt64 = stallSinceMs.map { uptimeMs >= $0 ? (uptimeMs - $0) : 0 } ?? 0
        let isStalled = stallSinceMs != nil
            && txDelta >= Self.minTxDeltaPackets
            && durationMs >= Self.minStallDurationMs
        return Sample(isStalled: isStalled, durationMs: isStalled ? durationMs : 0)
    }
}

struct RestoredTunnelHealth: Equatable, Sendable {
    let proxyRxPackets: UInt64
    let lastRxAgeMs: UInt64
    let txStalled: Bool
    let isNetworkSuspended: Bool
    let isEngineSleeping: Bool
}

enum RestoredTunnelFastPathPolicy {
    static let maxFreshRxAgeMs: UInt64 = 45_000

    /// Determines whether a cold-started app can optimistically display "Connected"
    /// while performing silent end-to-end verification in the background.
    /// Requires recent real upstream proxy RX (never masked by local direct/FakeIP traffic),
    /// no active stall/sleep/suspend, and zero prior restored-verification failures.
    static func canOptimisticallyTrust(
        health: RestoredTunnelHealth,
        restoredVerifyFailCount: Int
    ) -> Bool {
        guard restoredVerifyFailCount == 0 else { return false }
        guard !health.isNetworkSuspended, !health.isEngineSleeping else { return false }
        guard !health.txStalled else { return false }
        guard health.proxyRxPackets > 0 else { return false }
        return health.lastRxAgeMs < maxFreshRxAgeMs
    }
}

/// Keeps connected speedtest banner delays strictly aligned with the post-verification live delay
/// shown on the header card and active node row, preventing pre-switch UDP probe vs. verified RTT drift.
enum ConnectedLatencyNoticePolicy {
    enum BaselineKind: Equatable, Sendable {
        case sameMetricUDP
        case crossMetricHTTPS
    }

    /// Minimum same-metric UDP-probe gain (ms) required before opportunistically hot-switching.
    static let minSwitchGainMS = 20
    /// Maximum age (seconds) of a cached pure UDP baseline before it expires and falls back to live HTTPS,
    /// preventing hours-old fast UDP samples from blocking switches when the active node later degrades.
    static let udpBaselineMaxAgeSeconds: TimeInterval = 300.0

    static func freshUDPBaselineMS(
        sampleMS: Int?,
        recordedAt: TimeInterval?,
        now: TimeInterval
    ) -> Int? {
        guard let ms = sampleMS, ms > 0,
              let ts = recordedAt, ts.isFinite, now.isFinite,
              now >= ts, (now - ts) <= udpBaselineMaxAgeSeconds else {
            return nil
        }
        return ms
    }
    /// Cross-metric guard when the active node has no pure UDP baseline and falls back to live HTTPS RTT:
    /// prevents A <-> B ping-pong caused by the structural 70–110ms gap between 1-RTT UDP handshakes
    /// and multi-RTT HTTPS tunnel verification.
    static let crossMetricDegradedHTTPSFloorMS = 260
    static let crossMetricMinGainMS = 80
    static let crossMetricMaxCandidateUDPMS = 140

    static func shouldOpportunisticallySwitch(
        candidateDelayMS: Int,
        baselineDelayMS: Int,
        baselineKind: BaselineKind = .sameMetricUDP,
        candidateIsDetour: Bool,
        currentIsNearby: Bool
    ) -> Bool {
        guard candidateDelayMS > 0, baselineDelayMS > 0 else { return false }
        if currentIsNearby && candidateIsDetour {
            return false
        }
        switch baselineKind {
        case .sameMetricUDP:
            return baselineDelayMS - candidateDelayMS >= minSwitchGainMS
        case .crossMetricHTTPS:
            guard baselineDelayMS >= crossMetricDegradedHTTPSFloorMS,
                  candidateDelayMS < crossMetricMaxCandidateUDPMS else {
                return false
            }
            return baselineDelayMS - candidateDelayMS >= crossMetricMinGainMS
        }
    }

    static func resolvedSwitchNoticeDelays(
        verifiedNewMS: Int?,
        probedNewMS: Int,
        displayedOldMS: Int?,
        baselineOldMS: Int
    ) -> (newMS: Int, oldMS: Int?) {
        let newMS = (verifiedNewMS.flatMap { $0 > 0 ? $0 : nil }) ?? probedNewMS
        let candidateOld = (displayedOldMS.flatMap { $0 > 0 ? $0 : nil })
            ?? (baselineOldMS > 0 ? baselineOldMS : nil)
        let oldMS = candidateOld.flatMap { $0 > newMS ? $0 : nil }
        return (newMS, oldMS)
    }

    static func resolvedKeepNoticeDelay(
        verifiedCurrentMS: Int?,
        baselineMS: Int?
    ) -> Int? {
        if let verified = verifiedCurrentMS, verified > 0 { return verified }
        if let baseline = baselineMS, baseline > 0 { return baseline }
        return nil
    }

    enum KeepNoticeStyle: Equatable, Sendable {
        case lowestDual(udpMS: Int, tunnelMS: Int)
        case lowestUDPOnly(udpMS: Int)
        case lowestTunnelOnly(tunnelMS: Int)
        case stableDual(udpMS: Int, tunnelMS: Int)
        case stableUDPOnly(udpMS: Int)
        case stableTunnelOnly(tunnelMS: Int)
        case genericLowest
    }

    static func resolvedKeepNoticeStyle(
        verifiedCurrentMS: Int?,
        udpBaselineMS: Int?,
        bestCandidateUDPMS: Int?
    ) -> KeepNoticeStyle {
        let tunnel = verifiedCurrentMS.flatMap { $0 > 0 ? $0 : nil }
        let udp = udpBaselineMS.flatMap { $0 > 0 ? $0 : nil }
        let candidate = bestCandidateUDPMS.flatMap { $0 > 0 ? $0 : nil }
        if let udp {
            let isStrictlyLowest = candidate.map { udp <= $0 } ?? true
            if let tunnel {
                return isStrictlyLowest
                    ? .lowestDual(udpMS: udp, tunnelMS: tunnel)
                    : .stableDual(udpMS: udp, tunnelMS: tunnel)
            }
            return isStrictlyLowest
                ? .lowestUDPOnly(udpMS: udp)
                : .stableUDPOnly(udpMS: udp)
        }
        if let tunnel {
            let isStrictlyLowest = candidate.map { tunnel <= $0 } ?? true
            return isStrictlyLowest
                ? .lowestTunnelOnly(tunnelMS: tunnel)
                : .stableTunnelOnly(tunnelMS: tunnel)
        }
        return .genericLowest
    }
}

/// Resolves domain hosts directly over a bound physical interface (bypassing utun FakeIP DNS)
/// so connected TCP latency probes never deadlock on `198.18.0.0/15` or `fd00:198:18::/48`.
enum PhysicalDirectProbeHelper {
    static func strippedHost(_ raw: String) -> String {
        var h = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if h.hasPrefix("[") && h.hasSuffix("]") && h.count >= 2 {
            h.removeFirst()
            h.removeLast()
        }
        return h
    }

    static func isIPLiteral(_ raw: String) -> Bool {
        let h = strippedHost(raw)
        guard !h.isEmpty else { return false }
        var v4 = in_addr()
        if inet_pton(AF_INET, h, &v4) == 1 { return true }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, h, &v6) == 1 { return true }
        return false
    }

    static func isFakeIPAddress(_ raw: String) -> Bool {
        let h = strippedHost(raw)
        guard !h.isEmpty else { return false }
        var v4 = in_addr()
        if inet_pton(AF_INET, h, &v4) == 1 {
            return FakeIPPool.isFakeIP(UInt32(bigEndian: v4.s_addr))
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, h, &v6) == 1 {
            let data = withUnsafeBytes(of: &v6) { Data($0) }
            return FakeIPv6Pool.isFakeIPv6(data)
        }
        return false
    }

    static func buildDNSQuery(domain raw: String, qtype: UInt16, transactionID: UInt16) -> Data? {
        let host = raw.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty, host.utf8.count <= 253 else { return nil }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return nil }

        var packet = Data(capacity: 12 + host.utf8.count + 6)
        packet.append(UInt8((transactionID >> 8) & 0xFF))
        packet.append(UInt8(transactionID & 0xFF))
        packet.append(0x01) // RD = 1
        packet.append(0x00)
        packet.append(0x00); packet.append(0x01) // QDCOUNT = 1
        packet.append(0x00); packet.append(0x00) // ANCOUNT = 0
        packet.append(0x00); packet.append(0x00) // NSCOUNT = 0
        packet.append(0x00); packet.append(0x00) // ARCOUNT = 0

        for label in labels {
            let utf8 = Array(label.utf8)
            guard !utf8.isEmpty, utf8.count <= 63 else { return nil }
            packet.append(UInt8(utf8.count))
            packet.append(contentsOf: utf8)
        }
        packet.append(0x00)
        packet.append(UInt8((qtype >> 8) & 0xFF))
        packet.append(UInt8(qtype & 0xFF))
        packet.append(0x00); packet.append(0x01) // QCLASS = IN
        return packet
    }

    static func parseDNSResponse(_ data: Data, expectedTransactionID: UInt16, expectedQType: UInt16) -> [String] {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return [] }
        let txID = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
        guard txID == expectedTransactionID else { return [] }
        let flags = (UInt16(bytes[2]) << 8) | UInt16(bytes[3])
        guard (flags & 0x8000) != 0, (flags & 0x000F) == 0 else { return [] }

        let qdCount = Int((UInt16(bytes[4]) << 8) | UInt16(bytes[5]))
        let anCount = Int((UInt16(bytes[6]) << 8) | UInt16(bytes[7]))
        guard anCount > 0 else { return [] }

        var offset = 12
        for _ in 0..<qdCount {
            guard let next = skipDNSName(bytes, from: offset), next + 4 <= bytes.count else { return [] }
            offset = next + 4
        }

        var ips: [String] = []
        for _ in 0..<anCount {
            guard let next = skipDNSName(bytes, from: offset), next + 10 <= bytes.count else { break }
            let rtype = (UInt16(bytes[next]) << 8) | UInt16(bytes[next + 1])
            let rdlen = Int((UInt16(bytes[next + 8]) << 8) | UInt16(bytes[next + 9]))
            let rdataStart = next + 10
            guard rdataStart + rdlen <= bytes.count else { break }

            if rtype == expectedQType {
                if rtype == 1 && rdlen == 4 {
                    let ip = "\(bytes[rdataStart]).\(bytes[rdataStart + 1]).\(bytes[rdataStart + 2]).\(bytes[rdataStart + 3])"
                    if !isFakeIPAddress(ip) { ips.append(ip) }
                } else if rtype == 28 && rdlen == 16 {
                    var addr6 = in6_addr()
                    withUnsafeMutableBytes(of: &addr6) { dst in
                        dst.copyBytes(from: bytes[rdataStart..<(rdataStart + 16)])
                    }
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    if inet_ntop(AF_INET6, &addr6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                        let ip = String(cString: buf)
                        if !isFakeIPAddress(ip) { ips.append(ip) }
                    }
                }
            }
            offset = rdataStart + rdlen
        }
        return ips
    }

    private static func skipDNSName(_ bytes: [UInt8], from start: Int) -> Int? {
        var offset = start
        while offset < bytes.count {
            let len = Int(bytes[offset])
            if len == 0 {
                return offset + 1
            }
            if (len & 0xC0) == 0xC0 {
                return (offset + 2 <= bytes.count) ? (offset + 2) : nil
            }
            guard (len & 0xC0) == 0 else { return nil }
            offset += 1 + len
            guard offset <= bytes.count else { return nil }
        }
        return nil
    }

    /// Ordered direct UDP resolvers: IPv4 A queries first, followed by IPv6-transport A queries
    /// (so IPv4-only domains still resolve on IPv6-only/NAT64 cellular carriers for NWConnection synthesis),
    /// and finally IPv6 AAAA queries for IPv6-only targets.
    static let directResolvers: [(server: String, family: Int32, qtype: UInt16)] = [
        ("223.5.5.5", AF_INET, 1),
        ("119.29.29.29", AF_INET, 1),
        ("1.1.1.1", AF_INET, 1),
        ("2400:3200::1", AF_INET6, 1),
        ("2606:4700:4700::1111", AF_INET6, 1),
        ("2400:3200::1", AF_INET6, 28),
        ("2606:4700:4700::1111", AF_INET6, 28),
    ]

    static func resolveHostDirect(host: String, bindInterface: String?, timeoutSeconds: Double = 1.2) -> String? {
        let trimmed = strippedHost(host)
        guard !trimmed.isEmpty else { return nil }
        if isIPLiteral(trimmed) { return trimmed }

        let boundIfIndex: UInt32 = bindInterface.flatMap { $0.isEmpty ? nil : if_nametoindex($0) } ?? 0
        let deadlineNs = DispatchTime.now().uptimeNanoseconds + UInt64(max(0.2, timeoutSeconds) * 1_000_000_000)

        for entry in directResolvers {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            if nowNs >= deadlineNs { break }
            let remainingMs = Int((deadlineNs - nowNs) / 1_000_000)
            if remainingMs <= 20 { break }
            let perAttemptMs = min(300, remainingMs)
            if let ip = querySingleUDPResolver(
                domain: trimmed,
                server: entry.server,
                family: entry.family,
                qtype: entry.qtype,
                boundIfIndex: boundIfIndex,
                timeoutMs: perAttemptMs
            ) {
                return ip
            }
        }
        return nil
    }

    private static func querySingleUDPResolver(
        domain: String,
        server: String,
        family: Int32,
        qtype: UInt16,
        boundIfIndex: UInt32,
        timeoutMs: Int
    ) -> String? {
        let txID = UInt16.random(in: 1...UInt16.max)
        guard let query = buildDNSQuery(domain: domain, qtype: qtype, transactionID: txID) else { return nil }

        let fd = Darwin.socket(family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        if boundIfIndex > 0 {
            var idx = boundIfIndex
            if family == AF_INET6 {
                _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
            } else {
                _ = Darwin.setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
            }
        }

        let connected: Int32
        if family == AF_INET {
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = UInt16(53).bigEndian
            guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else { return nil }
            connected = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        } else {
            var addr6 = sockaddr_in6()
            addr6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            addr6.sin6_family = sa_family_t(AF_INET6)
            addr6.sin6_port = UInt16(53).bigEndian
            guard inet_pton(AF_INET6, server, &addr6.sin6_addr) == 1 else { return nil }
            connected = withUnsafePointer(to: &addr6) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
        guard connected == 0 else { return nil }

        let sent = query.withUnsafeBytes { rawBuf in
            Darwin.send(fd, rawBuf.baseAddress, rawBuf.count, 0)
        }
        guard sent == query.count else { return nil }

        let attemptDeadlineNs = DispatchTime.now().uptimeNanoseconds + UInt64(max(1, timeoutMs)) * 1_000_000
        while true {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            if nowNs >= attemptDeadlineNs { return nil }
            let remMs = Int32(max(1, min(Int((attemptDeadlineNs - nowNs) / 1_000_000), timeoutMs)))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, remMs)
            if ready < 0 {
                if errno == EINTR { continue }
                return nil
            }
            guard ready > 0, (pfd.revents & Int16(POLLIN)) != 0 else { return nil }
            break
        }

        var recvBuf = [UInt8](repeating: 0, count: 1500)
        let n = Darwin.recv(fd, &recvBuf, recvBuf.count, 0)
        guard n >= 12 else { return nil }
        let ips = parseDNSResponse(Data(recvBuf.prefix(n)), expectedTransactionID: txID, expectedQType: qtype)
        return ips.first
    }
}

// MARK: - Adaptive UDP Screening Wave Controller

struct AdaptiveWaveProfile: Equatable, Sendable {
    let tier: Int
    let batchSize: Int
    let pacingMicroseconds: UInt32
    let timeoutSeconds: TimeInterval
}

/// Smooth 4-tier adaptive concurrency controller with hysteresis for `FastHandshakeScreener`.
/// Starts at Tier 1 (32) on cellular to avoid carrier UDP burst rate-limiting, drops smoothly on
/// high packet loss, and requires 2 consecutive healthy waves before stepping back up.
struct AdaptiveWaveController: Equatable, Sendable {
    static let profiles: [AdaptiveWaveProfile] = [
        AdaptiveWaveProfile(tier: 0, batchSize: 64, pacingMicroseconds: 200, timeoutSeconds: 1.8),
        AdaptiveWaveProfile(tier: 1, batchSize: 32, pacingMicroseconds: 1_000, timeoutSeconds: 2.0),
        AdaptiveWaveProfile(tier: 2, batchSize: 16, pacingMicroseconds: 3_500, timeoutSeconds: 2.2),
        AdaptiveWaveProfile(tier: 3, batchSize: 8, pacingMicroseconds: 8_000, timeoutSeconds: 2.6),
    ]

    let isCellular: Bool
    private(set) var tierIndex: Int
    private(set) var consecutiveHealthyWaves: Int = 0

    init(isCellular: Bool) {
        self.isCellular = isCellular
        self.tierIndex = isCellular ? 1 : 0
    }

    var minTierIndex: Int { isCellular ? 1 : 0 }
    var maxTierIndex: Int { Self.profiles.count - 1 }
    var currentProfile: AdaptiveWaveProfile { Self.profiles[tierIndex] }

    /// Updates tier based on observed wave outcome and returns whether a brief settle cooldown is recommended.
    @discardableResult
    mutating func recordWave(tested: Int, passed: Int, elapsedMs: Int) -> Bool {
        guard tested > 0 else { return false }
        let safePassed = max(0, min(passed, tested))
        if safePassed == 0 && elapsedMs >= 500 {
            consecutiveHealthyWaves = 0
            tierIndex = min(maxTierIndex, tierIndex + 2)
            return true
        }
        let passRate = Double(safePassed) / Double(tested)
        if safePassed > 0 && passRate < 0.10 {
            consecutiveHealthyWaves = 0
            tierIndex = min(maxTierIndex, tierIndex + 1)
            return false
        }
        if passRate >= 0.25 {
            consecutiveHealthyWaves += 1
            if consecutiveHealthyWaves >= 2 {
                consecutiveHealthyWaves = 0
                tierIndex = max(minTierIndex, tierIndex - 1)
            }
        } else {
            consecutiveHealthyWaves = 0
        }
        return false
    }
}

// MARK: - Weak-Network / Node Degradation Auto-Failover Policy

struct NodeDegradationSample: Equatable, Sendable {
    let bootNow: TimeInterval
    let endpointKey: String
    let isAnyTLS: Bool
    let proxyRxPackets: UInt64
    let proxyRxBytes: UInt64
    let wgHandshakeFailures: UInt64
    let dnsProxyTimeouts: UInt64
    let proxyErrors: UInt64
    let anytlsPrimaryBreakerOpen: Bool
    let anytlsHandshakeFailures: UInt64
}

enum NodeDegradationDecision: Equatable, Sendable {
    case none
    case stage1Rebuild(reason: String)
    case stage2Failover(reason: String)
}

/// Evaluates sustained handshake failures, open AnyTLS circuit breakers, and high proxy timeout
/// degradation while enforcing post-handover grace windows and failover rate limits.
struct NodeDegradationTracker: Equatable, Sendable {
    static let postHandoverGraceSeconds: TimeInterval = 12.0
    static let handshakeWindowSeconds: TimeInterval = 20.0
    static let timeoutWindowSeconds: TimeInterval = 30.0
    static let maxFailoversPerWindow: Int = 3
    static let failoverWindowSeconds: TimeInterval = 180.0

    private var trackedEndpointKey: String?
    private var windowStartBoot: TimeInterval = 0
    private var baseProxyRxPackets: UInt64 = 0
    private var baseProxyRxBytes: UInt64 = 0
    private var baseWgHandshakeFailures: UInt64 = 0
    private var baseDnsProxyTimeouts: UInt64 = 0
    private var baseProxyErrors: UInt64 = 0
    private var baseAnytlsHandshakeFailures: UInt64 = 0
    private var consecutiveTimeoutWindows: Int = 0
    private var stage1RebuildAttemptedForDegradation: Bool = false
    private(set) var lastHandoverOrWakeBoot: TimeInterval = 0
    private var recentFailoverBoots: [TimeInterval] = []

    mutating func reset(preservingHandoverGrace: Bool = false) {
        trackedEndpointKey = nil
        windowStartBoot = 0
        baseProxyRxPackets = 0
        baseProxyRxBytes = 0
        baseWgHandshakeFailures = 0
        baseDnsProxyTimeouts = 0
        baseProxyErrors = 0
        baseAnytlsHandshakeFailures = 0
        consecutiveTimeoutWindows = 0
        stage1RebuildAttemptedForDegradation = false
        if !preservingHandoverGrace {
            lastHandoverOrWakeBoot = 0
            recentFailoverBoots.removeAll(keepingCapacity: true)
        }
    }

    mutating func recordHandoverOrWake(bootNow: TimeInterval) {
        lastHandoverOrWakeBoot = bootNow
        reset(preservingHandoverGrace: true)
    }

    mutating func evaluate(
        sample: NodeDegradationSample,
        autoFailoverEnabled: Bool,
        physicalNetworkSatisfied: Bool
    ) -> NodeDegradationDecision {
        guard autoFailoverEnabled, physicalNetworkSatisfied, sample.bootNow.isFinite else {
            return .none
        }
        if lastHandoverOrWakeBoot > 0 {
            if sample.bootNow < lastHandoverOrWakeBoot {
                lastHandoverOrWakeBoot = sample.bootNow
            }
            guard sample.bootNow - lastHandoverOrWakeBoot >= Self.postHandoverGraceSeconds else {
                return .none
            }
        }
        recentFailoverBoots.removeAll { sample.bootNow < $0 || (sample.bootNow - $0) > Self.failoverWindowSeconds }
        if recentFailoverBoots.count >= Self.maxFailoversPerWindow {
            return .none
        }

        if trackedEndpointKey != sample.endpointKey || windowStartBoot <= 0 || sample.bootNow < windowStartBoot {
            anchorWindow(to: sample)
            return .none
        }

        if sample.proxyRxPackets < baseProxyRxPackets
            || sample.proxyRxBytes < baseProxyRxBytes
            || sample.wgHandshakeFailures < baseWgHandshakeFailures
            || sample.dnsProxyTimeouts < baseDnsProxyTimeouts
            || sample.proxyErrors < baseProxyErrors
            || sample.anytlsHandshakeFailures < baseAnytlsHandshakeFailures {
            anchorWindow(to: sample)
            return .none
        }

        let elapsed = sample.bootNow - windowStartBoot
        let rxPktsDelta = sample.proxyRxPackets - baseProxyRxPackets
        let rxBytesDelta = sample.proxyRxBytes - baseProxyRxBytes
        let wgFailDelta = sample.wgHandshakeFailures - baseWgHandshakeFailures
        let dnsToDelta = sample.dnsProxyTimeouts - baseDnsProxyTimeouts
        let proxyErrDelta = sample.proxyErrors - baseProxyErrors
        let anytlsFailDelta = sample.anytlsHandshakeFailures - baseAnytlsHandshakeFailures

        // Fast-path A: sustained protocol handshake failure or open AnyTLS breaker -> direct Stage 2 failover.
        if !sample.isAnyTLS && elapsed <= Self.handshakeWindowSeconds && wgFailDelta >= 3 && rxPktsDelta == 0 {
            recentFailoverBoots.append(sample.bootNow)
            anchorWindow(to: sample)
            return .stage2Failover(reason: "wg_handshake_fail_burst(\(wgFailDelta))")
        }
        if sample.isAnyTLS && sample.anytlsPrimaryBreakerOpen && anytlsFailDelta >= 3 {
            recentFailoverBoots.append(sample.bootNow)
            anchorWindow(to: sample)
            return .stage2Failover(reason: "anytls_breaker_open(\(anytlsFailDelta))")
        }

        // Fast-path B: sustained high proxy DNS timeouts / proxy errors despite keepalive packets.
        if elapsed >= 15.0 {
            let highTimeoutDegraded = (dnsToDelta >= 4 || (sample.isAnyTLS && proxyErrDelta >= 8)) && rxBytesDelta < 1024
            if highTimeoutDegraded {
                consecutiveTimeoutWindows += 1
                anchorWindow(to: sample, preservingDegradationStreak: true)
                if consecutiveTimeoutWindows >= 2 {
                    if !stage1RebuildAttemptedForDegradation {
                        stage1RebuildAttemptedForDegradation = true
                        return .stage1Rebuild(reason: "proxy_timeout_degraded(dnsTo=\(dnsToDelta),err=\(proxyErrDelta))")
                    } else {
                        recentFailoverBoots.append(sample.bootNow)
                        anchorWindow(to: sample)
                        return .stage2Failover(reason: "proxy_timeout_persistent(dnsTo=\(dnsToDelta),err=\(proxyErrDelta))")
                    }
                }
            } else if elapsed >= Self.timeoutWindowSeconds || rxBytesDelta >= 4096 {
                anchorWindow(to: sample)
            }
        }
        return .none
    }

    private mutating func anchorWindow(to sample: NodeDegradationSample, preservingDegradationStreak: Bool = false) {
        trackedEndpointKey = sample.endpointKey
        windowStartBoot = sample.bootNow
        baseProxyRxPackets = sample.proxyRxPackets
        baseProxyRxBytes = sample.proxyRxBytes
        baseWgHandshakeFailures = sample.wgHandshakeFailures
        baseDnsProxyTimeouts = sample.dnsProxyTimeouts
        baseProxyErrors = sample.proxyErrors
        baseAnytlsHandshakeFailures = sample.anytlsHandshakeFailures
        if !preservingDegradationStreak {
            consecutiveTimeoutWindows = 0
            stage1RebuildAttemptedForDegradation = false
        }
    }
}

struct CellularInterfaceCandidate: Equatable, Sendable {
    let name: String
    let index: UInt32
}

enum CellularInterfaceSelectionPolicy {
    /// Selects the primary cellular interface index from `NWPath.availableInterfaces` cellular entries.
    /// Priority:
    /// 1. `pdp_ip0` (primary cellular data PDP context).
    /// 2. Any non-`pdp_ip` cellular interface name.
    /// 3. Only when `pathSatisfied == true` (iOS confirms an active internet route), the first `pdp_ip*`
    ///    entry in `NWPath` order (e.g. `pdp_ip3#2` during Dual-SIM/eSIM or 5G carrier PDP rotation).
    /// When `pathSatisfied == false`, auxiliary `pdp_ip1+` contexts (VoLTE/IMS) are not selected.
    static func selectFromNWPath(
        cellularInterfaces: [CellularInterfaceCandidate],
        pathSatisfied: Bool
    ) -> UInt32 {
        let valid = cellularInterfaces.filter { $0.index > 0 }
        if let pdp0 = valid.first(where: { $0.name == "pdp_ip0" }) {
            return pdp0.index
        }
        if let nonPdp = valid.first(where: { !$0.name.hasPrefix("pdp_ip") }) {
            return nonPdp.index
        }
        if pathSatisfied, let fallback = valid.first {
            return fallback.index
        }
        return 0
    }
}

enum AutoProtocolAdjudicationPolicy {
    /// Plain WireGuard (`wg`) must beat obfuscated AmneziaWG (`awg`) by strictly more than this
    /// latency margin (ms) before Auto mode gives up AWG's DPI obfuscation.
    static let awgLatencyAdvantageMarginMS: Int = 25

    static func selectWinner(
        awgCount: Int,
        awgLatencyMS: Int?,
        wgCount: Int,
        wgLatencyMS: Int?
    ) -> WARPProtocol {
        switch (awgLatencyMS, wgLatencyMS) {
        case let (a?, w?):
            let awgComplete = awgCount >= 3
            let wgComplete = wgCount >= 3
            if awgComplete != wgComplete {
                return awgComplete ? .awg : .wg
            }
            return (w + awgLatencyAdvantageMarginMS) < a ? .wg : .awg
        case (.some, nil):
            return .awg
        case (nil, .some):
            return .wg
        case (nil, nil):
            return .awg
        }
    }
}
