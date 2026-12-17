import Foundation
import Testing
@testable import FreefallCore

@Suite struct LegacyURLTests {
    @Test func strictLinksRejectInvalidEncodingAndCredentials() throws {
        for text in ["https://example.com/a b", "https://ex ample.com", "https://example.com/%zz",
                     "https://user@example.com", "https://example.com/%00", "https://example.com/line%0Abreak"] {
            #expect(throws: OpenTarget.LinkError.self) { try OpenTarget.linkURL(text) }
        }
        #expect(try OpenTarget.linkURL("https://example.com/a%20b")?.absoluteString == "https://example.com/a%20b")
        #expect(try OpenTarget.linkURL("mailto:a@example.com?subject=Hi%20there") != nil)
    }
}
