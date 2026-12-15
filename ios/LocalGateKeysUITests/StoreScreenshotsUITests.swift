import XCTest

/// App Store screenshots (docs/store/campaign/apple-raw/): puts the simulator in the store orientation (iPad: landscape)
/// before the screens are captured with `simctl` and `-LGKScreen` launches. Run:
/// `xcodebuild test -scheme LocalGateKeysUITests -destination id=<udid> -only-testing:LocalGateKeysUITests/StoreScreenshotsUITests`.
final class StoreScreenshotsUITests: XCTestCase {
    @MainActor
    func testStoreOrientation() throws {
        XCUIDevice.shared.orientation = UIDevice.current.userInterfaceIdiom == .pad ? .landscapeLeft : .portrait
        sleep(2)
    }
}
