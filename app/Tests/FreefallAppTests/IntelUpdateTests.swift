import Foundation
import Testing
@testable import FreefallApp
@testable import FreefallCore

@MainActor
@Suite struct IntelUpdateTests {
    @Test func intelCannotStartTheOfficialUpdateRunnerEvenWithDailyChecksEnabled() throws {
        #if arch(x86_64)
        let name = "ai.freefall.intel-updates.\(UUID().uuidString)"
        let store = try #require(UserDefaults(suiteName: name))
        defer { store.removePersistentDomain(forName: name) }
        let state = AppState(store: store)
        state.updateDaily = true
        let updater = UpdateController(state: state, appURL: URL(fileURLWithPath: "/nonexistent/Freefall.app"))
        #expect(!UpdateController.supportsOfficialUpdates)
        #expect(updater.runner() == nil)
        updater.start()
        updater.dailyTick()
        updater.check(.user)
        updater.handle(.upToDate("99.0.0"), trigger: .user)
        updater.askToRollback()
        let offer = UpdateCheck.Offer(current: "0.0.0", version: "99.0.0", tag: "v99.0.0",
            asset: .init(name: "Freefall-arm64.dmg", size: 1, sha256: "unused"))
        let staged = UpdateInstaller.Staged(app: URL(fileURLWithPath: "/nonexistent/ARM.app"), version: "99.0.0")
        updater.handle(.available(offer), trigger: .user)
        updater.askToDownload(offer)
        updater.download(offer)
        updater.askToRestart(offer, staged)
        updater.install(staged)
        #expect(updater.phase == .idle)
        #expect(updater.lastCheck == nil)
        #expect(state.updateNote == nil)
        #expect(UpdateController.intelUpdateNotice.contains("Apple Silicon"))
        #else
        #expect(UpdateController.supportsOfficialUpdates)
        #endif
    }
}
