import XCTest
import StoreKit
import StoreKitTest
import AppShared
@testable import LocalGateKeys

/// Runs the real StoreKit 2 code against ios/App/StoreKit/LocalGateKeys.storekit in a local test session.
@MainActor
final class StoreKitPurchaseTests: XCTestCase {
    var session: SKTestSession!

    override func setUp() async throws {
        // The local StoreKit daemon has hung once under heavy load (2026-11-15, a parallel Mac test run): with
        // `-test-timeouts-enabled YES` such a hang fails this test after a minute instead of stalling the whole run.
        executionTimeAllowance = 60
        session = try SKTestSession(configurationFileNamed: "LocalGateKeys")
        session.resetToDefaultState()
        session.disableDialogs = true
        session.clearTransactions()
    }

    override func tearDown() async throws { session?.clearTransactions() }

    /// Runs one StoreKit call with a time limit. The local StoreKit daemon has stalled under load (a full parallel
    /// run, 2026-11-15 and 2026-11-21: a call never returned and the whole run waited 20+ minutes); without
    /// `-test-timeouts-enabled` `executionTimeAllowance` does not apply, so the test fails here instead.
    /// Returns false after a timeout: the caller then stops the test (`guard await within(...) else { return }`), and the
    /// stalled call's task is cancelled so it does not go on writing to this test's locals after it ended.
    @discardableResult
    private func within(_ what: String, seconds: Double = 30, _ body: @escaping @MainActor () async -> Void) async -> Bool {
        // An unstructured task and a flag: a task group would wait for the stalled call before returning.
        final class Flag: @unchecked Sendable { var done = false }
        let flag = Flag()
        let task = Task { @MainActor in await body(); flag.done = true }
        let deadline = Date().addingTimeInterval(seconds)
        while !flag.done && Date() < deadline { try? await Task.sleep(for: .milliseconds(100)) }
        let done = flag.done
        if !done {
            task.cancel()
            XCTFail("StoreKit did not answer \(what) within \(Int(seconds)) s (local StoreKit daemon stalled)")
        }
        return done
    }

    func test_storekit_purchase_and_restore() async throws {
        let store = StoreKitPurchases()
        var entitledAtStart = true, offer = ProOffer.unavailable, outcome: PurchaseOutcome?, entitledAfterBuy = false
        guard await within("isEntitled", { entitledAtStart = await store.isEntitled() }) else { return }
        XCTAssertFalse(entitledAtStart)
        guard await within("offer", { offer = await store.offer() }) else { return }
        guard case .available = offer else { return XCTFail("\(offer)") }
        guard await within("purchase", { outcome = try? await store.purchase() }) else { return }
        XCTAssertEqual(outcome, .purchased)
        guard await within("isEntitled after buy", { entitledAfterBuy = await store.isEntitled() }) else { return }
        XCTAssertTrue(entitledAfterBuy)

        let p = ProModel(purchases: store, licenseKeys: [:])
        guard await within("restore", { await p.restore() }) else { return }
        XCTAssertTrue(p.isPro)

        session.clearTransactions()
        var entitledAfterClear = true
        guard await within("isEntitled after clearing", { entitledAfterClear = await store.isEntitled() }) else { return }
        XCTAssertFalse(entitledAfterClear)
    }

    func test_storekit_product_is_a_non_consumable_without_family_sharing() async throws {
        var fetched: Result<[Product], Error> = .success([])
        guard await within("products", {
            do { fetched = .success(try await Product.products(for: [StoreKitPurchases.productID])) } catch { fetched = .failure(error) }
        }) else { return }
        let product = try XCTUnwrap(try fetched.get().first)
        XCTAssertEqual(product.type, .nonConsumable)
        XCTAssertFalse(product.isFamilyShareable)
        XCTAssertTrue(product.displayPrice.contains("29.99"), product.displayPrice)
        let posix = Locale(identifier: "en_US_POSIX")
        let expected = try XCTUnwrap(Decimal(string: "29.99", locale: posix))
        // The product's own offer price, as a Decimal, must be exactly 29.99. `Product.price` itself reads 4
        // on hosts whose region uses a decimal comma: the test session's storekitd writes the offer as
        // "29,99" (host region) and `Product` parses it as en_US. The offer string is the product's data.
        let json = try JSONSerialization.jsonObject(with: product.jsonRepresentation) as? [String: Any]
        guard let attributes = json?["attributes"] as? [String: Any],
              let offer = (attributes["offers"] as? [[String: Any]])?.first,
              let priceString = offer["priceString"] as? String else { return XCTFail("no offer price") }
        XCTAssertEqual(Decimal(string: priceString.replacingOccurrences(of: ",", with: "."), locale: posix), expected)
        XCTAssertEqual(offer["currencyCode"] as? String, "USD")
        if priceString.contains(".") { XCTAssertEqual(product.price, expected) }
    }

    /// The item-limit gate end to end through the real StoreKit test session: blocked, buy, allowed;
    /// then a fresh model with no entitlement in memory restores and is allowed again.
    func test_gate_end_to_end_buy_then_restore() async throws {
        let store = MemoryStore(snapshot(numberedNotes(ItemLimit.freeItems)))
        let pro = ProModel(purchases: StoreKitPurchases(), licenseKeys: [:])
        guard await within("refresh", { await pro.refresh() }) else { return }
        XCTAssertFalse(pro.isPro)
        func newNote(_ p: ProModel) -> EditorModel {
            let e = EditorModel(store: store, pro: p, editing: nil, kind: .note, clock: TestClock(1_800_000_000),
                                random: SystemRandomSource(), background: FakeBackgroundTasks())
            e.set(e.titleKey, "More"); e.set("body", "x")
            return e
        }
        let blocked = newNote(pro)
        XCTAssertEqual(blocked.save(), .needsPro)
        XCTAssertTrue(blocked.showUpgrade)
        guard await within("buy", { await pro.buy() }) else { return }
        XCTAssertNil(pro.message)
        XCTAssertTrue(pro.isPro)
        XCTAssertEqual(newNote(pro).save(), .saved)

        let fresh = ProModel(purchases: StoreKitPurchases(), licenseKeys: [:])
        XCTAssertFalse(fresh.isPro)
        guard await within("restore", { await fresh.restore() }) else { return }
        XCTAssertTrue(fresh.isPro)
        XCTAssertEqual(newNote(fresh).save(), .saved)
        XCTAssertEqual(store.commits, 2)

        // With the transactions gone, restore must find nothing: the entitlement above came from restore
        // reading the store, not from a model already holding it.
        session.clearTransactions()
        let cleared = ProModel(purchases: StoreKitPurchases(), licenseKeys: [:])
        guard await within("restore after clearing", { await cleared.restore() }) else { return }
        XCTAssertFalse(cleared.isPro)
        XCTAssertEqual(newNote(cleared).save(), .needsPro)
    }

    // MARK: no product (not yet in App Store Connect, or not in this storefront)

    func test_missing_product_is_unavailable_and_buy_never_reaches_storekit() async throws {
        let store = StoreKitPurchases(productID: "pro_not_configured")
        var offer = ProOffer.unavailable, bought: Result<PurchaseOutcome, Error>?
        guard await within("offer", { offer = await store.offer() }) else { return }
        XCTAssertEqual(offer, .unavailable)
        guard await within("purchase", {
            do { bought = .success(try await store.purchase()) } catch { bought = .failure(error) }
        }) else { return }
        switch bought {
        case .failure(let error)?: XCTAssertEqual(error as? ProPurchaseError, .unavailable)
        default: XCTFail("bought a missing product")
        }
        let p = ProModel(purchases: store, licenseKeys: [:])
        guard await within("loadPrice", { await p.loadPrice() }) else { return }
        XCTAssertFalse(p.canBuy)
        XCTAssertEqual(p.message, "Pro isn't available yet")
        guard await within("buy", { await p.buy() }) else { return }
        XCTAssertEqual(p.message, "Pro isn't available yet")
        XCTAssertFalse(p.isPro)
    }
}
