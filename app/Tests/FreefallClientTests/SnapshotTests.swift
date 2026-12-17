import CoreMedia
import CoreVideo
import Foundation
import ScreenCaptureKit
import Testing
@testable import FreefallClient

/// Synthetic pixels only: no SCStream is started and no permission is asked.
@Suite struct SnapshotTests {
    @Test func testFirstFrameStopsBeforeReplyAndLateErrorsDoNotReplyAgain() {
        var events: [String] = []
        let result = SnapshotCompletion<Int>(cleanup: { events.append("stop") }, reply: {
            events.append("reply:\($0 ?? -1)")
        })
        result.finish(42)
        result.finish(99)
        result.finish(nil)
        #expect(result.isFinished)
        #expect(events == ["stop", "reply:42"])
    }

    @Test func testTimeoutCancellationOrStartupFailureWinsOverLateFrames() {
        var stops = 0
        var replies: [Int?] = []
        let result = SnapshotCompletion<Int>(cleanup: { stops += 1 }, reply: { replies.append($0) })
        result.finish(nil)
        result.finish(42)
        result.finish(nil)
        #expect(stops == 1)
        #expect(replies.count == 1)
        #expect(replies.first! == nil)
    }

    @Test func testCleanupCanReenterWithoutASecondReply() {
        var count = 0
        var result: SnapshotCompletion<Int>!
        result = SnapshotCompletion(cleanup: { result.finish(nil) }, reply: { _ in count += 1 })
        result.finish(42)
        #expect(count == 1)
        result = nil
    }

    @Test func testOnlyValidCompleteFramesAreAccepted() throws {
        for status in [SCFrameStatus.idle, .blank, .suspended, .started, .stopped] {
            #expect(StreamSnapshot.completeImage(in: try sample(status: status)) == nil)
        }
        #expect(StreamSnapshot.completeImage(in: try sample(status: nil)) == nil)
        let complete = try sample(status: .complete)
        #expect(StreamSnapshot.completeImage(in: complete) != nil)
        CMSampleBufferInvalidate(complete)
        #expect(StreamSnapshot.completeImage(in: complete) == nil)
    }

    private func sample(status: SCFrameStatus?) throws -> CMSampleBuffer {
        var pixels: CVPixelBuffer?
        #expect(CVPixelBufferCreate(kCFAllocatorDefault, 8, 8, kCVPixelFormatType_32BGRA,
                                   nil, &pixels) == kCVReturnSuccess)
        let image = try #require(pixels)
        var format: CMVideoFormatDescription?
        #expect(CMVideoFormatDescriptionCreateForImageBuffer(allocator: kCFAllocatorDefault,
                        imageBuffer: image, formatDescriptionOut: &format) == noErr)
        var timing = CMSampleTimingInfo(duration: .invalid, presentationTimeStamp: .zero, decodeTimeStamp: .invalid)
        var buffer: CMSampleBuffer?
        #expect(CMSampleBufferCreateReadyWithImageBuffer(allocator: kCFAllocatorDefault, imageBuffer: image,
                        formatDescription: try #require(format), sampleTiming: &timing,
                        sampleBufferOut: &buffer) == noErr)
        let result = try #require(buffer)
        if let status {
            let attachments = try #require(CMSampleBufferGetSampleAttachmentsArray(result, createIfNecessary: true))
            let info = unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: NSMutableDictionary.self)
            info[SCStreamFrameInfo.status.rawValue] = status.rawValue
        }
        return result
    }
}
