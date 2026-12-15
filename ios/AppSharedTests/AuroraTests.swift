import XCTest
import SwiftUI
@testable import AppShared

final class AuroraTests: XCTestCase {
    func test_reduce_transparency_is_plain_background() {
        XCTAssertNil(AuroraStyle.blobOpacity(dark: false, reduceTransparency: true, increasedContrast: false))
        XCTAssertNil(AuroraStyle.blobOpacity(dark: true, reduceTransparency: true, increasedContrast: true))
    }

    func test_opacity_light_dark_and_contrast() {
        XCTAssertEqual(AuroraStyle.blobOpacity(dark: false, reduceTransparency: false, increasedContrast: false), 0.35)
        XCTAssertEqual(AuroraStyle.blobOpacity(dark: true, reduceTransparency: false, increasedContrast: false), 0.45)
        XCTAssertEqual(AuroraStyle.blobOpacity(dark: false, reduceTransparency: false, increasedContrast: true), 0.175)
        XCTAssertEqual(AuroraStyle.blobOpacity(dark: true, reduceTransparency: false, increasedContrast: true), 0.225)
    }

    func test_avatar_initials() {
        XCTAssertNil(AvatarInitials.from(""))
        XCTAssertNil(AvatarInitials.from("  "))
        XCTAssertNil(AvatarInitials.from("12"))
        XCTAssertEqual(AvatarInitials.from("ip"), "IP")
        XCTAssertEqual(AvatarInitials.from(" i p "), "IP")
        XCTAssertEqual(AvatarInitials.from("Alex Morgan"), "AM")
        XCTAssertEqual(AvatarInitials.from("abc"), "AB")
        XCTAssertEqual(AvatarInitials.from("é"), "É")
    }

    func test_initials_setting_round_trips_and_is_capped() {
        let d = UserDefaults(suiteName: "aurora-\(UUID().uuidString)")!
        let s = AppSettings(defaults: d)
        XCTAssertEqual(s.initials, "")
        s.initials = "alex"
        XCTAssertEqual(AppSettings(defaults: d).initials, "AL")
    }

    /// 2026-11-25: the group surface's top highlight was a gradient stroke over the whole group, fading over 8% of its
    /// height. The Vault list is one group per section (thousands of points tall with a few hundred items), and Core
    /// Animation redrew that stroke in software each time the lazy list re-measured while scrolling: 0.3 to 0.65 s
    /// hangs. The highlight now stays in a fixed band at the top: 100 pt down a 2,000 pt group the side border is the
    /// same as halfway down (the old fade still lit it there), while the top edge is still lit.
    @MainActor
    func test_group_surface_highlight_stays_in_a_fixed_band_at_the_top() throws {
        let view = Color.clear.frame(width: 120, height: 2_000)
            .modifier(GroupSurface(cornerRadius: 22))
            .environment(\.colorScheme, .dark)
        let renderer = ImageRenderer(content: view)
        renderer.scale = 1
        let image = try XCTUnwrap(renderer.cgImage)
        let width = image.width, height = image.height
        XCTAssertEqual(height, 2_000)
        var pixels = [UInt8](repeating: 0, count: width * height * 4)
        let context = try XCTUnwrap(CGContext(data: &pixels, width: width, height: height, bitsPerComponent: 8,
                                              bytesPerRow: width * 4, space: CGColorSpaceCreateDeviceRGB(),
                                              bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
        context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
        // Rows from the top (the bitmap's first row is the image's top row).
        func brightness(x: Int, y: Int) -> Int { let i = (y * width + x) * 4; return Int(pixels[i]) + Int(pixels[i + 1]) + Int(pixels[i + 2]) }
        let plainSide = brightness(x: 0, y: 1_000)
        XCTAssertEqual(brightness(x: 0, y: 100), plainSide, accuracy: 3, "the highlight must not run down the sides")
        XCTAssertEqual(brightness(x: 0, y: 160), plainSide, accuracy: 3)
        XCTAssertGreaterThan(brightness(x: 60, y: 0), brightness(x: 60, y: 1_000) + 15, "the top edge is still lit")
        XCTAssertEqual(GroupSurface.highlightBand(cornerRadius: 22), 88)
    }
}
