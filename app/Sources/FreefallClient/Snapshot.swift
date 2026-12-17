import CoreMedia
import Foundation
import ScreenCaptureKit

/// Serialized by the capture queue. All terminal paths share one cleanup and
/// one reply, including a late frame/error after cancellation or timeout.
final class SnapshotCompletion<Value> {
    private var reply: ((Value?) -> Void)?
    private let cleanup: () -> Void
    var isFinished: Bool { reply == nil }

    init(cleanup: @escaping () -> Void, reply: @escaping (Value?) -> Void) {
        self.cleanup = cleanup
        self.reply = reply
    }

    func finish(_ value: Value?) {
        guard let reply else { return }
        self.reply = nil  // cleanup/reply may reenter
        cleanup()
        reply(value)
    }
}

/// Ventura's replacement for SCScreenshotManager: the first complete frame
/// from a short-lived stream with exactly the caller's filter/configuration.
/// Owned by ScreenCapturer until it replies. All state lives on its queue.
final class StreamSnapshot: NSObject, SCStreamOutput, SCStreamDelegate {
    private let queue: DispatchQueue
    private let reply: (CVPixelBuffer?) -> Void
    private var stream: SCStream?
    private var timeout: DispatchWorkItem?
    private lazy var completion = SnapshotCompletion<CVPixelBuffer>(cleanup: { [weak self] in
        self?.timeout?.cancel()
        self?.timeout = nil
        self?.stopStream()
    }, reply: reply)

    init(queue: DispatchQueue, reply: @escaping (CVPixelBuffer?) -> Void) {
        self.queue = queue
        self.reply = reply
        super.init()
    }

    func start(filter: SCContentFilter, configuration: SCStreamConfiguration) {
        guard !completion.isFinished, stream == nil else { return }
        let s = SCStream(filter: filter, configuration: configuration, delegate: self)
        stream = s
        do {
            try s.addStreamOutput(self, type: .screen, sampleHandlerQueue: queue)
        } catch {
            completion.finish(nil)
            return
        }
        let deadline = DispatchWorkItem { [weak self] in self?.completion.finish(nil) }
        timeout = deadline
        queue.asyncAfter(deadline: .now() + 3, execute: deadline)
        // Keep the request alive until startup returns. If stop/timeout won
        // the race, a successful late start must also be stopped.
        s.startCapture { [self] error in
            queue.async { [self] in
                if completion.isFinished {
                    if error == nil { s.stopCapture { _ in } }
                } else if error != nil {
                    completion.finish(nil)
                }
            }
        }
    }

    func cancel() { completion.finish(nil) }

    private func stopStream() {
        let s = stream
        stream = nil
        s?.stopCapture { _ in }
    }

    /// Valid but idle/blank buffers are not fresh pictures. Kept pure so
    /// synthetic sample buffers can exercise this without capturing a screen.
    static func completeImage(in sample: CMSampleBuffer) -> CVPixelBuffer? {
        guard sample.isValid, let image = sample.imageBuffer,
              let info = (CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: false)
                          as? [[SCStreamFrameInfo: Any]])?.first,
              let raw = info[.status] as? Int, SCFrameStatus(rawValue: raw) == .complete else { return nil }
        return image
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen, let image = Self.completeImage(in: sampleBuffer) else { return }
        completion.finish(image)
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        queue.async { [self] in completion.finish(nil) }
    }
}
