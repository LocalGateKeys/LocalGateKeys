import XCTest
import AppShared
import LGKCore
@testable import LocalGateKeys

/// UX audit 2026-11-18 (second batch): app-side helpers (sync names, conflict search, recovery phrase progress).
final class UXAuditAppleAppTests: XCTestCase {
    func test_peer_is_named_by_its_enrolled_name_else_its_short_id() {
        let id = "54cf9842-0000-4000-8000-000000000001"
        XCTAssertEqual(SyncWording.peerName("SAM-PC", id), "SAM-PC")
        XCTAssertEqual(SyncWording.peerName(nil, id), SyncWording.shortID(id))
        XCTAssertEqual(SyncWording.peerName("   ", id), SyncWording.shortID(id))
    }

    /// "Review them" searches for the conflict copies' suffix: keep the two in step.
    func test_conflict_search_matches_the_conflict_suffix() {
        XCTAssertEqual(" (\(SyncWording.conflictSearch))", ConflictSuffix.suffix)
        // Field merge (F9): the desktop's wording, as copies are now made only when the same detail changed.
        XCTAssertTrue(SyncWording.conflictCopies(2).hasPrefix("2 conflict copies made since unlock"))
        XCTAssertTrue(SyncWording.mergedChanges(3).contains("combined in 3 items"))
    }

    func test_recovery_phrase_progress_counts_and_flags_finished_unknown_words() {
        XCTAssertEqual(PhraseProgress.countText("abandon ability able"), "3 of 24 words")
        XCTAssertEqual(PhraseProgress.countText("  ABANDON\n ability "), "2 of 24 words")
        // The word still being typed is never flagged; a finished one is.
        XCTAssertEqual(PhraseProgress.unknownWords("abandon abil"), [])
        XCTAssertEqual(PhraseProgress.unknownWords("abandon abil "), ["abil"])
        XCTAssertEqual(PhraseProgress.unknownWords("Abandon ability "), [])
        XCTAssertEqual(PhraseProgress.unknownText(["abil", "zzz"]), "Not in the word list: abil, zzz. Check the spelling.")
    }

    /// 2026-11-28: commas, numbering (as the setup screen shows the words) and line breaks separate words like spaces.
    func test_recovery_phrase_accepts_commas_numbers_and_new_lines() {
        XCTAssertEqual(PhraseProgress.countText("abandon, ability, able"), "3 of 24 words")
        XCTAssertEqual(PhraseProgress.countText("1. abandon 2. ability\n3. able"), "3 of 24 words")
        XCTAssertEqual(PhraseProgress.countText("abandon,ability;able-about"), "4 of 24 words")
        XCTAssertEqual(PhraseProgress.unknownWords("abandon, ability,"), [], "a comma does not make a word unknown")
        XCTAssertEqual(PhraseProgress.unknownWords("1. abandon 2. abil, "), ["abil"])
        XCTAssertEqual(PhraseProgress.unknownWords("abandon, abil"), [], "the word being typed is not flagged")

        // A real phrase, written each way, gives the same entropy as the plain spaced phrase.
        let entropy = Data((0..<32).map { UInt8($0 &* 7 &+ 3) })
        let phrase = try! BIP39.phrase(entropy: entropy)
        let words = phrase.split(separator: " ").map(String.init)
        let written = [
            words.joined(separator: ", "),
            words.joined(separator: ","),
            words.joined(separator: "\n"),
            words.enumerated().map { "\($0.offset + 1). \($0.element)" }.joined(separator: "\n"),
            words.enumerated().map { "\($0.offset + 1)) \($0.element.uppercased())" }.joined(separator: "  "),
        ]
        for text in written {
            XCTAssertEqual(try BIP39.entropy(from: PhraseProgress.cleaned(text)), entropy, String(text.prefix(30)))
        }
        // Line breaks already worked; commas and numbers needed the clean-up.
        for (i, text) in written.enumerated() where i != 2 {
            XCTAssertThrowsError(try BIP39.entropy(from: text), "without the clean-up: \(text.prefix(30))")
        }
        XCTAssertEqual(PhraseProgress.countText(written[3]), "24 of 24 words")
        XCTAssertEqual(PhraseProgress.unknownWords(written[3] + " "), [])
    }
}
