"""Owner scripts: generators that refuse to overwrite hand edits or to crash on bad input, secrets kept
off command lines, the shared browser-profile pattern, pinned XcodeGen on the Mac and CI settings."""
from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


@pytest.fixture(autouse=True)
def _isolated_data_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALGATEKEYS_DATA_DIR", str(tmp_path / "data"))


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"lgk_test_{name}", SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_appstore_generator_refuses_to_overwrite_listings(monkeypatch, tmp_path):
    gen = _load("make_appstore_1_5")
    monkeypatch.setattr(gen, "D", tmp_path)
    edited = tmp_path / "listing-1.5.de.json"
    edited.write_text('{"name": "hand edited"}\n', encoding="utf-8")
    with pytest.raises(SystemExit) as stop:
        gen.main([])
    assert "--force" in str(stop.value)
    assert edited.read_text(encoding="utf-8") == '{"name": "hand edited"}\n'


def test_appstore_generator_has_no_assert_checks():
    # Limits must hold under python -O too.
    assert not re.search(r"^\s*assert\b", (SCRIPTS / "make_appstore_1_5.py").read_text(encoding="utf-8"), re.M)


@pytest.mark.parametrize("flat", [[0x41], [0x41, 2, 0x61], [0x41, 0, 0x61]])
def test_casefold_validate_exits_with_a_message_on_bad_tables(flat):
    gen = _load("make_casefold_kotlin")
    with pytest.raises(SystemExit) as stop:
        gen.validate(flat)
    assert "malformed row" in str(stop.value)


def test_casefold_validate_counts_rows():
    assert _load("make_casefold_kotlin").validate([0x41, 1, 0x61, 0x42, 2, 0x62, 0x63]) == 2


def test_casefold_version_missing_is_a_clear_error(monkeypatch, tmp_path):
    gen = _load("make_casefold_kotlin")
    swift = tmp_path / "Casefold.swift"
    swift.write_text("// no version here\n", encoding="utf-8")
    monkeypatch.setattr(gen, "SWIFT", swift)
    with pytest.raises(SystemExit) as stop:
        gen.main()
    assert "no Unicode version" in str(stop.value)


def test_test_certificate_password_comes_from_the_environment(monkeypatch, tmp_path):
    certs = _load("msix_test_certificate")
    seen = {}
    monkeypatch.setattr(certs, "create", lambda out, subject, password: seen.update(pw=password) or (out, out))
    monkeypatch.setattr(certs.getpass, "getpass", lambda prompt="": pytest.fail("prompted although the variable is set"))
    monkeypatch.setenv("LGK_MSIX_TEST_PFX_PASSWORD", "from-env")
    assert certs.main([str(tmp_path), "--subject", "CN=LocalGateKeys Test Signing"]) == 0
    assert seen["pw"] == "from-env"
    with pytest.raises(SystemExit):
        certs.main([str(tmp_path), "--subject", "CN=X", "--password", "on-the-command-line"])
    msix = (SCRIPTS / "build_msix_package.ps1").read_text(encoding="utf-8")
    assert "--password $TestPfxPassword" not in msix
    assert "$env:LGK_MSIX_TEST_PFX_PASSWORD = $TestPfxPassword" in msix


def test_publish_scripts_pass_paths_through_the_environment():
    feed = (SCRIPTS / "publish_release_feed.ps1").read_text(encoding="utf-8")
    revocations = (SCRIPTS / "publish_revocations.ps1").read_text(encoding="utf-8")
    for text in (feed, revocations):
        assert "r'$Root" not in text and "r'$OutPath'" not in text
    assert "os.environ['LGK_FEED_SRC']" in feed
    assert "os.environ['LGK_REVOCATIONS_OUT']" in revocations


def test_browser_profile_pattern_is_shared_and_catches_profile_files():
    pattern = (ROOT / ".github" / "browser-profile-paths.regex").read_text(encoding="utf-8").strip()
    assert "-f .github/browser-profile-paths.regex" in (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "browser-profile-paths.regex" in (SCRIPTS / "ci_local.ps1").read_text(encoding="utf-8")
    for bad in ("a/Local State", "x/Secure Preferences", "p/key4.db", "p/logins.json", "c/Default/Cache/f_000005"):
        assert re.search(pattern, bad), bad
    for good in ("docs/README.md", "src/localvault/cookies.py", "tests/logins.json.txt"):
        assert not re.search(pattern, good), good
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    assert not [p for p in tracked.splitlines() if re.search(pattern, p)]


def test_mac_ci_uses_the_pinned_xcodegen_from_ci():
    mac = (SCRIPTS / "ci_local_mac.sh").read_text(encoding="utf-8")
    assert "brew install xcodegen" not in mac
    assert "XCODEGEN_SHA256" in mac and "shasum -a 256 -c" in mac
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert re.search(r'^\s*XCODEGEN_VERSION: *"[0-9.]+"', ci, re.M)
    assert re.search(r'^\s*XCODEGEN_SHA256: *"[0-9a-f]{64}"', ci, re.M)


def test_ci_does_not_cancel_runs_on_main():
    for name in ("ci.yml", "security.yml"):
        text = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
        block = text[text.index("\nconcurrency:"):]
        block = block[:block.index("\n\n")]
        assert "cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in block
        assert "github.sha" in block


def test_codeql_scans_release_tooling():
    config = (ROOT / ".github" / "codeql" / "codeql-config.yml").read_text(encoding="utf-8")
    ignored = re.findall(r"^\s*-\s*(\S+)", config, re.M)
    assert "scripts" not in ignored
    assert all(not p.startswith("scripts") or "vectors" in p or "test" in p for p in ignored)


def test_gitleaks_allowlist_is_anchored():
    text = (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
    assert "'''(^|/)tests?/'''" not in text and "'''^docs/store/'''" not in text
    # Public-by-design values are allowed only on their exact lines, not for whole files.
    block = text[text.index("Values that are public by design"):]
    block = block[:block.index("[[allowlists]]")]
    assert 'condition = "AND"' in block and "regexes" in block


def test_native_host_self_check_trims_what_lgk_trims():
    def trimmed(name: str) -> set[str]:
        spec = importlib.util.spec_from_file_location(f"lgk_test_{name}", ROOT / "build-personal" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return set(module.TRIMMED)

    native = trimmed("lgk_native_entry")
    assert trimmed("lgk_cli_entry") <= native
    assert {"cryptography", "cffi", "argon2", "localvault.vault"} <= native


def test_mac_push_hook_runs_supply_chain_and_python_checks():
    hook = (ROOT / ".githooks" / "pre-push").read_text(encoding="utf-8")
    darwin = hook[hook.index("  Darwin)"):hook.index("esac", hook.index("  Darwin)"))]
    assert "scripts/supply_chain_scan.py" in darwin
    assert "-m pytest" in darwin
    assert subprocess.run(["bash", "-n", str(ROOT / ".githooks" / "pre-push")]).returncode == 0 or sys.platform == "win32"
