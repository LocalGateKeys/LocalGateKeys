from pathlib import Path


def test_from_source_installer_is_retired() -> None:
    # Windows ships through the Microsoft Store only; a source checkout uses repair_browser_bridge.ps1.
    root = Path(__file__).resolve().parents[1]
    assert not (root / "scripts" / "install_windows.ps1").exists()


def test_uninstaller_preserves_vault_data_by_default() -> None:
    root = Path(__file__).resolve().parents[1]
    script = (root / "scripts" / "uninstall_windows.ps1").read_text(encoding="utf-8")
    assert "[switch]$RemoveData" in script
    assert 'Join-Path $env:LOCALAPPDATA "Programs\\LocalGateKeys"' in script
    assert 'Join-Path $env:LOCALAPPDATA "LocalGateKeys"' in script
    assert "if ($RemoveData)" in script
    assert "Encrypted profile data was preserved" in script


def test_rgb_camera_models_are_hash_pinned_and_packaged_only_with_agent() -> None:
    root = Path(__file__).resolve().parents[1]
    fetch = (root / "scripts" / "fetch_face_models.ps1").read_text(encoding="utf-8")
    model_code = (root / "src" / "localvault" / "face_models.py").read_text(encoding="utf-8")
    build = (root / "scripts" / "build_personal_installer.ps1").read_text(encoding="utf-8-sig")
    agent_spec = (root / "LocalGateKeys.spec").read_text(encoding="utf-8")
    native_spec = (root / "LocalGateKeysNativeHost.spec").read_text(encoding="utf-8")
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")

    for digest in (
        "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4",
        "fb143eea07838aa532d1c95df5f69899974ea0140e1fba05e94204be13ed74ee",
    ):
        assert digest in model_code
        assert digest.upper() in fetch
    assert "fetch_face_models.ps1" in build
    assert "localvault/models" in agent_spec
    assert "'cv2', 'numpy'" in native_spec
    assert "localvault.app.face_capture" in native_spec
    assert "opencv-contrib-python>=4.13.0.92,<5" in pyproject
