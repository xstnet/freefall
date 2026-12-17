import Testing
@testable import FreefallClient

@Suite struct SnapshotGeometryTests {
    @Test func sameSizedCropMoveDropsTheOldSnapshotBeforeMasking() throws {
        let (c, box) = try QuietStreamTests().capturer(quiet: 1.5, answer: false)
        c.quietTick()
        let pixels = try SecureFieldMaskTests.white()
        // A completed region change can keep the same dimensions. Its old
        // pixels must never reach password masking with the new coordinates.
        c.snapshotGeneration &+= 1
        c.display.x += 20
        var masks = 0
        c.secureFields = { _ in masks += 1; return .mask([]) }
        box.pending?(pixels)
        QuietStreamTests().drain(c)
        #expect(box.frames.isEmpty && masks == 0 && !c.snapshotPending)

        // A fresh request in the new generation still works.
        c.quietTick()
        box.pending?(pixels)
        QuietStreamTests().drain(c)
        #expect(box.frames.count == 1 && masks == 1)
        #expect(box.frames.first?.display.x == c.display.x)
    }

    @Test func aSnapshotThatCompletesAfterStopSendsNothing() throws {
        let (c, box) = try QuietStreamTests().capturer(quiet: 1.5, answer: false)
        c.quietTick()
        c.stop()
        box.pending?(try SecureFieldMaskTests.white())
        QuietStreamTests().drain(c)
        #expect(box.frames.isEmpty && !c.snapshotPending)
    }
}
