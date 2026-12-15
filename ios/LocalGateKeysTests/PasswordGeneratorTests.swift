import XCTest
import AppShared
@testable import LocalGateKeys

final class PasswordGeneratorTests: XCTestCase {
    func test_defaults_match_the_desktop() {
        let o = GeneratorOptions()
        XCTAssertEqual(o.mode, .password)
        XCTAssertEqual(o.length, 20)
        XCTAssertTrue(o.lowercase && o.uppercase && o.digits && o.symbols && o.avoidAmbiguous)
        XCTAssertEqual(o.symbolSet, "!@#$%^&*()-_=+[]{}:,.?")
        XCTAssertEqual(o.exclude, "")
        XCTAssertEqual(o.minDigits, 1); XCTAssertEqual(o.minSymbols, 1)
        XCTAssertEqual(o.words, 6); XCTAssertEqual(o.separator, "-")
        XCTAssertFalse(o.capitalize); XCTAssertFalse(o.appendNumber)
        XCTAssertEqual(PasswordGenerator.ambiguous, Set("Il1O0o|`'\""))
    }

    func test_password_uses_every_group_and_skips_ambiguous() throws {
        for seed in UInt8(0)..<40 {
            let pw = try PasswordGenerator(random: CountingRandom(start: seed)).generate(GeneratorOptions())
            XCTAssertEqual(pw.count, 20)
            XCTAssertTrue(pw.contains { $0.isLowercase }); XCTAssertTrue(pw.contains { $0.isUppercase })
            XCTAssertTrue(pw.contains { $0.isNumber })
            XCTAssertTrue(pw.contains { "!@#$%^&*()-_=+[]{}:,.?".contains($0) })
            XCTAssertFalse(pw.contains { PasswordGenerator.ambiguous.contains($0) })
        }
    }

    /// The real random path: minimum digits and symbols other than the defaults are honoured every time.
    func test_non_default_minimums_hold_with_system_random() throws {
        var o = GeneratorOptions(); o.minDigits = 5; o.minSymbols = 4
        let gen = PasswordGenerator(random: SystemRandomSource())
        for _ in 0..<200 {
            let pw = try gen.generate(o)
            XCTAssertEqual(pw.count, 20)
            XCTAssertGreaterThanOrEqual(pw.filter(\.isNumber).count, 5, pw)
            XCTAssertGreaterThanOrEqual(pw.filter { o.symbolSet.contains($0) }.count, 4, pw)
        }
    }

    /// The real random path picks every character about equally often (a modulo bias or a broken rejection step
    /// would skew it). 128,000 draws over 26 letters: about 4,900 each; the bounds are many standard deviations wide.
    func test_system_random_characters_are_evenly_spread() throws {
        var o = GeneratorOptions()
        o.uppercase = false; o.digits = false; o.symbols = false; o.avoidAmbiguous = false; o.length = 64
        o.minDigits = 0; o.minSymbols = 0
        let gen = PasswordGenerator(random: SystemRandomSource())
        var counts: [Character: Int] = [:]
        for _ in 0..<2_000 { for c in try gen.generate(o) { counts[c, default: 0] += 1 } }
        XCTAssertEqual(Set(counts.keys), Set("abcdefghijklmnopqrstuvwxyz"))
        let expected = Double(2_000 * 64) / 26
        for (c, n) in counts {
            XCTAssertEqual(Double(n), expected, accuracy: expected * 0.15, "character \(c)")
        }
    }

    func test_fixed_random_is_deterministic_and_lengths_clamp() throws {
        let a = try PasswordGenerator(random: CountingRandom(start: 7)).generate(GeneratorOptions())
        let b = try PasswordGenerator(random: CountingRandom(start: 7)).generate(GeneratorOptions())
        XCTAssertEqual(a, b)
        var o = GeneratorOptions(); o.length = 3
        XCTAssertEqual(try PasswordGenerator(random: SystemRandomSource()).generate(o).count, 8)
        o.length = 999
        XCTAssertEqual(try PasswordGenerator(random: SystemRandomSource()).generate(o).count, 256)
        o = GeneratorOptions(); o.lowercase = false; o.uppercase = false; o.digits = false; o.symbols = false
        XCTAssertThrowsError(try PasswordGenerator(random: SystemRandomSource()).generate(o))
        o = GeneratorOptions(); o.lowercase = false; o.uppercase = false; o.symbols = false; o.length = 8
        XCTAssertTrue(try PasswordGenerator(random: SystemRandomSource()).generate(o).allSatisfy(\.isNumber), "PIN")
    }

    func test_passphrase_uses_the_desktop_word_list() throws {
        let words = PasswordGenerator.wordlist
        XCTAssertGreaterThanOrEqual(words.count, 1000)
        XCTAssertTrue(words.allSatisfy { $0.count >= 3 && $0.count <= 12 && $0.allSatisfy { ("a"..."z").contains(String($0)) } })
        var o = GeneratorOptions(); o.mode = .passphrase
        let phrase = try PasswordGenerator(random: CountingRandom()).generate(o)
        let parts = phrase.split(separator: "-").map(String.init)
        XCTAssertEqual(parts.count, 6)
        XCTAssertTrue(parts.allSatisfy { words.contains($0) })
        o.capitalize = true; o.appendNumber = true; o.separator = "."; o.words = 3
        let p2 = try PasswordGenerator(random: CountingRandom()).generate(o)
        XCTAssertEqual(p2.split(separator: ".").count, 3)
        XCTAssertTrue(p2.first!.isUppercase)
        XCTAssertTrue(Int(p2.suffix(2)).map { (10...99).contains($0) } ?? false)
    }
}

final class PasswordGeneratorG2Tests: XCTestCase {
    func test_missing_or_short_wordlist_falls_back_to_the_desktop_list() throws {
        XCTAssertEqual(PasswordGenerator.parseWordlist(nil), PasswordGenerator.fallbackWordlist)
        XCTAssertEqual(PasswordGenerator.parseWordlist(""), PasswordGenerator.fallbackWordlist)
        XCTAssertEqual(PasswordGenerator.parseWordlist("apple\nbanana\n"), PasswordGenerator.fallbackWordlist)
        XCTAssertEqual(PasswordGenerator.fallbackWordlist.first, "acorn")
        XCTAssertEqual(PasswordGenerator.fallbackWordlist.last, "zone")
        let p = try PasswordGenerator(random: SystemRandomSource())
            .passphrase(words: 4, separator: "-", capitalize: false, appendNumber: false, wordlist: [])
        XCTAssertEqual(p.split(separator: "-").count, 4)
        XCTAssertTrue(p.split(separator: "-").allSatisfy { PasswordGenerator.fallbackWordlist.contains(String($0)) })
    }

    func test_length_cap_matches_desktop() {
        XCTAssertEqual(PasswordGenerator.lengthRange, 8...256)
        XCTAssertEqual(PasswordGenerator.wordsRange, 3...16)
    }

    func test_generator_options_persist_and_reset_to_desktop_defaults() {
        let settings = AppSettings(defaults: scratchDefaults("gen"))
        let store = GeneratorDefaults(settings: settings)
        XCTAssertEqual(store.load(), GeneratorOptions(), "nothing saved: desktop defaults")
        var o = GeneratorOptions(); o.mode = .passphrase; o.length = 32; o.symbols = false; o.words = 9; o.separator = "_"
        store.save(o)
        XCTAssertEqual(GeneratorDefaults(settings: AppSettings(defaults: settings.defaults)).load(), o)
        store.reset()
        XCTAssertEqual(store.load(), GeneratorOptions())
        XCTAssertNil(settings.generatorOptionsData)
    }

    func test_corrupt_saved_options_fall_back_to_defaults() {
        let settings = AppSettings(defaults: scratchDefaults("gen"))
        settings.generatorOptionsData = Data("{nope".utf8)
        XCTAssertEqual(GeneratorDefaults(settings: settings).load(), GeneratorOptions())
    }
}

final class PasswordGeneratorAnswerTests: XCTestCase {
    private func answer(_ words: Int, seed: UInt8 = 0) throws -> [String] {
        var o = GeneratorOptions()
        o.mode = .answer; o.answerWords = words
        return try PasswordGenerator(random: CountingRandom(start: seed)).generate(o).components(separatedBy: " ")
    }

    func test_answer_mode_word_count() throws {
        var o = GeneratorOptions(); o.mode = .answer
        XCTAssertEqual(o.answerWords, 3)
        XCTAssertEqual(try PasswordGenerator(random: SystemRandomSource()).generate(o).components(separatedBy: " ").count, 3)
        XCTAssertEqual(try answer(1).count, 2)
        XCTAssertEqual(try answer(2).count, 2)
        XCTAssertEqual(try answer(6).count, 6)
        XCTAssertEqual(try answer(99).count, 6)
        XCTAssertEqual(PasswordGenerator.answerWordsRange, 2...6)
    }

    func test_answer_mode_charset() throws {
        for seed in UInt8(0)..<40 {
            let text = try answer(4, seed: seed).joined(separator: " ")
            XCTAssertNotNil(text.range(of: "^[a-z]+( [a-z]+)+$", options: .regularExpression), text)
        }
    }

    func test_answer_words_from_eff_list() throws {
        let list = Set(PasswordGenerator.wordlist)
        for seed in UInt8(0)..<40 { XCTAssertTrue(try answer(6, seed: seed).allSatisfy(list.contains)) }
    }

    func test_options_saved_before_answer_words_still_decode() throws {
        let old = """
        {"mode":"passphrase","length":30,"lowercase":true,"uppercase":true,"digits":true,"symbols":false,
         "avoidAmbiguous":true,"symbolSet":"!","exclude":"","minDigits":1,"minSymbols":1,"words":9,
         "separator":".","capitalize":true,"appendNumber":false}
        """
        let o = try JSONDecoder().decode(GeneratorOptions.self, from: Data(old.utf8))
        XCTAssertEqual(o.words, 9); XCTAssertEqual(o.length, 30); XCTAssertEqual(o.answerWords, 3)
        var a = GeneratorOptions(); a.mode = .answer; a.answerWords = 5
        XCTAssertEqual(try JSONDecoder().decode(GeneratorOptions.self, from: JSONEncoder().encode(a)), a)
    }
}

private extension XCTestCase {
    /// A fresh UserDefaults suite whose plist is removed again when the test ends.
    func scratchDefaults(_ prefix: String) -> UserDefaults {
        let name = "\(prefix)-\(UUID().uuidString)"
        addTeardownBlock { UserDefaults().removePersistentDomain(forName: name) }
        return UserDefaults(suiteName: name)!
    }
}
