"""The LocalGateKeys window: builds the controller, services, bridge and host, then runs the WebView2 page."""
from __future__ import annotations

import logging
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, cast

from ..i18n import t

if TYPE_CHECKING:
    from webview import Window

_log = logging.getLogger(__name__)
# How long a page may take to load before the window is closed rather than run unlocked.
_LOAD_TIMEOUT = 60


# WebView2 reads these from the process environment and lets them override the app's own options: for example
# WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=... would open a DevTools channel into the
# unlocked window, and WEBVIEW2_BROWSER_EXECUTABLE_FOLDER would load another browser build (pentest W26-1).
# A program running as the same user can set them in HKCU\Environment without admin rights.
WEBVIEW2_ENV_PREFIX = "WEBVIEW2_"


def scrub_webview2_environment(environ: Any = None) -> list[str]:
    """Remove every ``WEBVIEW2_*`` variable before WebView2 starts; returns the names removed."""
    import os

    env = os.environ if environ is None else environ
    removed = [name for name in list(env) if name.upper().startswith(WEBVIEW2_ENV_PREFIX)]
    for name in removed:
        env.pop(name, None)
    if removed:
        _log.warning("Ignored WebView2 environment overrides: %s", ", ".join(sorted(removed)))
    return removed

def build_icon_provider(controller: Any, bus: Any, factory: Callable[..., Any] | None = None) -> Any:
    """Item icons (memory only): app icons for desktop logins; website icons only while "Show website icons" is on
    (off by default) and strict offline mode is off. Both are read from ``controller.settings`` at each use, and the
    icons are dropped at lock. ``factory`` defaults to ``app.icons.IconProvider``."""
    if factory is None:
        from ..app.icons import IconProvider

        factory = IconProvider
    icons = factory(offline=lambda: getattr(controller.settings, "strict_offline_mode", True) is not False,
                    on_ready=lambda: bus.emit("items.changed", {}),
                    website_icons=lambda: getattr(controller.settings, "website_icons", False) is True)
    controller.on_lock.append(icons.clear)
    return icons


def run() -> None:
    import webview  # type: ignore[import-not-found]

    from ..crash_dumps import disable_crash_dumps

    disable_crash_dumps()  # no WER memory dump of a process that holds the decrypted vault

    from ..api.bridge import PAGE_CALLS, Api, page_api
    from ..app.controller import WebController
    from ..config import BRAND_NAME
    from ..settings import AppSettings
    from .bus import EventBus, QueuedSink
    from .ui_port import WebUiPort
    from .window import (
        OFF_SCREEN,
        FileDialogs,
        PaletteWindow,
        PopupWindow,
        WindowOps,
        apply_glass,
        block_foreign_navigation,
        install_call_guard,
        native_handle,
        origin_of,
        ui_index_path,
    )

    index = ui_index_path()
    from ..app.startup import prepare_startup

    # The legacy-data decision comes first: nothing is written to the data folder before it.
    startup, profiles = prepare_startup()
    if not startup.pending:
        # A restore may have moved the previous vault aside before a crash. Recover it before settings and the
        # controller inspect profile contents or report whether the vault exists.
        active = profiles.active_profile()
        if active is not None:
            from ..vault_restore import recover_vault_restore

            recover_vault_restore(profiles.vault_path(active.id))

    def secure_data_folder() -> None:
        # Main app only, once per launch (never the native host): skipped when the ACL is already owner-only.
        from ..config import secure_data_dir_once

        secure_data_dir_once()

    if startup.pending:
        startup.on_ready.append(secure_data_folder)
    else:
        secure_data_folder()

    def clean_open_copies() -> None:
        # Decrypted copies left by a crash or a file that was still open at exit.
        from ..attachments import cleanup_open_copies

        try:
            if profiles.active_profile() is not None:
                cleanup_open_copies(profiles.profile_dir())
                second = profiles.profile_dir() / ".lgk-d"  # a duress vault's own folder (duress.DECOY_DIR)
                if second.is_dir():
                    cleanup_open_copies(second)
        except OSError:
            # Best-effort file/OS step: failure is harmless here, so it is ignored.
            pass

    if not startup.pending:
        clean_open_copies()
    startup.on_ready.append(clean_open_copies)
    import sys

    def repair_start_with_windows() -> None:
        if getattr(sys, "frozen", False):
            # Repair Run entries written by older builds (console window, no --background).
            from ..startup import sync_start_with_windows

            try:
                sync_start_with_windows(bool(AppSettings.load().start_with_windows))
            except OSError:
                # Best-effort file/OS step: failure is harmless here, so it is ignored.
                pass

    if startup.pending:
        startup.on_ready.append(repair_start_with_windows)
    else:
        repair_start_with_windows()
    bus = EventBus()
    port = WebUiPort(bus)
    settings = AppSettings.load()
    from .. import i18n

    i18n.set_language(i18n.resolve(settings.language, i18n.os_locale()))
    controller = WebController(profiles=profiles, settings=settings, bus=bus)
    from ..app import developer_prefs

    # The developer switches come from the open vault: loaded before every other unlock hook, off before every
    # other lock hook (the SSH agent pipe follows them).
    developer_prefs.attach(controller)
    controller.on_lock.append(port.cancel_all)
    controller.startup = startup
    startup.on_ready.append(cast(Callable[[], None], controller._publish))
    ops: dict[str, Any] = {}

    class _LateOps:
        def minimize(self) -> None:
            ops["ops"].minimize()

        def toggle_maximize(self) -> None:
            ops["ops"].toggle_maximize()

        def close(self) -> None:
            ops["ops"].close()

        def hwnd(self) -> int | None:
            return ops["ops"].hwnd() if "ops" in ops else None

        def set_theme(self, appearance: str) -> None:
            if "ops" in ops:
                ops["ops"].set_theme(appearance)

        def show(self) -> None:
            if "ops" in ops:
                ops["ops"].show()

        def hide(self) -> None:
            if "ops" in ops:
                ops["ops"].hide()

        def raise_window(self) -> None:
            if "ops" in ops:
                ops["ops"].raise_window()

    class _LateDialogs:
        def open_file(self, title: str, file_types: tuple[str, ...] | None = None) -> Any:
            if file_types:
                return ops["dialogs"].open_file(title, file_types)
            return ops["dialogs"].open_file(title)

        def save_file(self, title: str, name: str) -> Any:
            return ops["dialogs"].save_file(title, name)

        def choose_folder(self, title: str) -> Any:
            return ops["dialogs"].choose_folder(title)


    from .host import WebAgentHost

    background = "--background" in sys.argv
    late_ops = _LateOps()
    api = Api(controller, port, late_ops, dialogs=_LateDialogs())
    # Both pages reach only the public calls: a facade object, and a guard that drops any other name
    # (pywebview would otherwise walk dotted names like "_controller.lock" from the js_api object).
    js_api = page_api(api)
    install_call_guard(PAGE_CALLS)
    # Links leave only through system_open_url's web-link check, never pywebview's new-window handler.
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = False
    # No --allow-file-access-from-files: the pages are served over the local http server.
    webview.settings["ALLOW_FILE_URLS"] = False
    # The small popup a fill started outside the app uses (classic compact unlock and account choice).
    # create_window is typed Window | None; it returns the new Window for these calls.
    popup_window = cast("Window", webview.create_window(
        t("main.unlockLocalgatekeys"), url=str(index.with_name("popup.html")), js_api=js_api, width=460, height=620,
        x=OFF_SCREEN, y=OFF_SCREEN, resizable=False, on_top=True, hidden=True, background_color="#0C1424",
        text_select=False,
    ))
    popup = PopupWindow(popup_window)
    host = WebAgentHost(controller, port, bus, window=late_ops, popup=popup)
    # The quick-search palette the quick-access shortcut opens (setting quick_access_palette).
    palette_window = cast("Window", webview.create_window(
        BRAND_NAME, url=str(index.with_name("palette.html")), js_api=js_api, width=640, height=420,
        x=OFF_SCREEN, y=OFF_SCREEN, frameless=True, resizable=False, on_top=True, hidden=True, background_color="#0C1424", text_select=False,
    ))
    palette = PaletteWindow(palette_window)
    palette.disabled = True  # until its navigation lock is installed (attach_palette)
    host.palette = palette
    api._palette_hide = host.hide_palette
    api._palette_hide_window = palette.hide
    api._palette_show_again = palette.show
    api._palette_target = lambda: palette.target_hwnd
    api._start_autotype_watch()  # auto-type: remembers the last non-LocalGateKeys window while it is on
    controller.on_lock.append(host.hide_palette)  # the palette locks with the vault
    api._connections._extension = lambda: (host.last_extension_version, host.last_extension_seen)
    api._passkey_doctor.extension = lambda: (host.last_extension_version, host.last_extension_seen)
    api._developer.apply_agent = host.apply_ssh_agent
    api._developer.agent_status = host.ssh_agent_status
    # A pipe name held by another account: SSH_AUTH_SOCK is removed until the agent starts properly again.
    host.on_ssh_agent_status = api._developer.agent_pipe_status
    api._developer.agent_pipe_status(host.ssh_agent_status())
    icons = build_icon_provider(controller, bus)
    api._home.icons = icons

    from .. import windows_passkey_provider

    # Windows passkey provider (MSIX): start-up clean-up, the switch, and the names-only metadata sync after unlock
    # and item changes. Nothing on lock: Windows keeps the names (owner decision).
    passkey_provider = windows_passkey_provider.attach(controller=controller, bus=bus, run_on_ui=host.run_on_ui,
                                                       toast=lambda kind, text: host.set_status(text, kind))

    def settings_changed(key: str) -> None:
        if key == "windows_passkey_provider":
            passkey_provider.changed()
            return
        if key == "passkeys_enabled":
            passkey_provider.passkeys_changed()  # off: Windows drops the names; on: full sync
        if key == "quick_access_hotkey":
            host.restart_hotkeys()
            return
        if key == "hide_from_capture":
            hide = controller.settings.hide_from_capture
            ops["ops"].set_capture_protection(hide)
            popup.set_capture_protection(hide)
            palette.set_capture_protection(hide)
            return
        if key in ("strict_offline_mode", "website_icons"):
            icons.clear()  # a policy change never carries icons fetched under the old one
        host.apply_overlay()
        host._refresh_tray()

    api._settings.on_change.append(settings_changed)
    from ..licence_link import watch_for_installs

    def licence_installed_elsewhere() -> None:
        # A localgatekeys://install-licence/ link was opened while this app runs.
        host.run_on_ui(api._licence.after_unlock)
        controller._publish()
        host.show_main_window()
        host.raise_window()
        host.set_status(t("main.proLicenceInstalled"))

    watch_for_installs(licence_installed_elsewhere)
    from .. import share_open

    def open_shared_files() -> None:
        # A .lgkshare file was double-clicked: show the window; once unlocked, take it into the inbox.
        if not share_open.has_pending():
            return
        host.show_main_window()
        host.raise_window()
        arrived, refused = host.run_on_ui(
            lambda: share_open.receive_pending(controller.is_unlocked, api._share.receive_file))
        if refused:
            host.set_status(refused, "error")
        if arrived:
            host.post(lambda: host._navigate("incoming"))

    share_open.watch(open_shared_files)
    import threading

    controller.on_unlock.append(lambda: threading.Thread(target=open_shared_files, name="share-open-unlock",
                                                         daemon=True).start())
    window = cast("Window", webview.create_window(
        BRAND_NAME, url=str(index), js_api=js_api, width=1180, height=760, min_size=(900, 600),
        background_color="#0C1424", text_select=False, hidden=background,
    ))
    exiting = {"value": False}

    def exit_app() -> None:
        exiting["value"] = True
        try:
            popup_window.destroy()
        except Exception:  # noqa: BLE001, S110 - already gone
            pass
        try:
            palette_window.destroy()
        except Exception:  # noqa: BLE001, S110 - already gone
            pass
        window.destroy()

    host.on_exit = exit_app
    from ..app.desktop import DesktopService

    # Desktop fills ask in the popup; it shows itself for each question, so nothing raises the main window.
    desktop = DesktopService(controller, host.popup_port, bus, serialise=lambda fn: host.run_on_ui(fn, timeout=90),
                             ensure_unlocked=host.ensure_unlocked, reauthenticate=host.reauthenticate,
                             raise_window=lambda: None)
    api._desktop = desktop  # type: ignore[attr-defined]  # read back with getattr in bridge_core
    host.desktop_fill = desktop.fill_foreground
    host.desktop_fill_window = desktop.fill_window
    ops["ops"] = WindowOps(window)
    ops["dialogs"] = FileDialogs(window)

    def on_closing() -> Any:
        if not exiting["value"] and not host.close_requested():
            return False  # hidden to the tray; keep running
        # Runs on the WinForms UI thread: evaluate_js there would deadlock, so
        # the page is detached before anything below emits.
        bus.attach(lambda _js: None)
        bus.attach(lambda _js: None, key="popup")
        bus.attach(lambda _js: None, key="palette")
        # Revoke leases first: a desktop fill or browser request still running stops before its next write.
        controller.guard.invalidate()
        port.cancel_all()  # wake prompts first: their threads must not hold up stopping the pipe server
        host.stop_integrations()
        controller.stop()
        # Locking sweeps decrypted document copies no app holds; finish_at_exit below takes care of the rest.
        controller.lock(t("host.appClosed"))
        try:
            # A copied secret the lock could not clear (another app held the clipboard) is retried here:
            # the background retries end with the process.
            controller.clipboard.finish()
        except Exception:  # noqa: BLE001 - best-effort at exit
            _log.warning("Clipboard not cleared at exit", exc_info=True)
        # Copies no app holds are deleted now; one still open is deleted by a detached helper once its app closes.
        from ..open_copy_watch import finish_at_exit

        try:
            folder = controller.profiles.profile_dir() if controller.profiles.active_profile() else None
            finish_at_exit(folder)
            from ..duress import DECOY_DIR

            # The other folder too: the real one after a duress session, or a duress vault's own folder.
            other = (folder.parent if folder.name == DECOY_DIR else folder / DECOY_DIR) if folder else None
            if other is not None and other.is_dir():
                finish_at_exit(other)
        except Exception:  # noqa: BLE001 - the next launch still sweeps
            _log.warning("Open documents could not be handed over at exit", exc_info=True)
        port.cancel_all()

    window.events.closing += on_closing

    def on_popup_closing() -> Any:
        if exiting["value"]:
            return True
        host.popup_closed()  # closing the popup cancels that fill; the window is kept for the next one
        return False

    popup_window.events.closing += on_popup_closing

    def on_palette_closing() -> Any:
        if exiting["value"]:
            return True
        host.hide_palette()  # Alt+F4 hides the palette; the window is kept for the next shortcut
        return False

    palette_window.events.closing += on_palette_closing

    def attach_palette(app_origin: str) -> None:
        # Fail closed like the popup: without its navigation lock the palette stays disabled and
        # the shortcut opens the app's Quick access page instead.
        if not palette_window.events.loaded.wait(_LOAD_TIMEOUT):
            _log.error("The palette page did not load; the quick-access shortcut opens the app instead")
            return
        try:
            block_foreign_navigation(palette_window, app_origin)
        except Exception:  # noqa: BLE001 - logged; the palette stays disabled
            _log.error("Navigation lock not installed on the palette; it is disabled", exc_info=True)
            return
        bus.attach(QueuedSink(palette_window.evaluate_js), key="palette")
        palette.disabled = False

    def attach_popup(app_origin: str) -> None:
        # Fail closed: a popup whose navigation lock is missing is never shown or attached.
        if not popup_window.events.loaded.wait(_LOAD_TIMEOUT):
            _log.error("The popup page did not load; desktop and browser prompts are disabled")
            popup.disable()
            return
        try:
            block_foreign_navigation(popup_window, app_origin)
        except Exception:  # noqa: BLE001 - logged; the popup stays hidden for good
            _log.error("Navigation lock not installed on the popup; it is disabled", exc_info=True)
            popup.disable()
            return
        bus.attach(QueuedSink(popup_window.evaluate_js), key="popup")

    def on_start(win: Any) -> None:
        # pywebview calls this before the native form exists; glass and the
        # navigation lock need the shown window and its WebView2 core.
        install_call_guard(PAGE_CALLS)  # again: covers a platform module that imported js_bridge_call meanwhile
        win.events.shown.wait(15)
        if not win.events.loaded.wait(_LOAD_TIMEOUT):
            _log.error("The app page did not load; closing instead of running without the navigation lock")
            exit_app()
            return
        app_origin = origin_of(win.get_current_url() or "")
        try:
            block_foreign_navigation(win, app_origin)
        except Exception:  # noqa: BLE001 - logged; never run the bridge without the lock
            _log.error("Navigation lock not installed; closing the window", exc_info=True)
            exit_app()
            return
        bus.attach(QueuedSink(win.evaluate_js))
        ops["ops"].handle = native_handle(win)
        hide_from_capture = getattr(controller.settings, "hide_from_capture", True) is not False
        ops["ops"].set_capture_protection(hide_from_capture)
        popup.set_capture_protection(hide_from_capture)
        palette.set_capture_protection(hide_from_capture)
        glass = apply_glass(win)
        ops["ops"].set_theme(controller.settings.appearance)
        api._glass = glass
        if not glass:
            win.evaluate_js('document.documentElement.dataset.glass = "off"')
        import threading

        threading.Thread(target=attach_popup, args=(app_origin,), name="lgk-popup-attach", daemon=True).start()
        threading.Thread(target=attach_palette, args=(app_origin,), name="lgk-palette-attach", daemon=True).start()
        controller.start()
        api._schedule.start()
        api._sync.enable()  # background sync while unlocked (never in tests)
        api._removal.start()  # erase a vault another device removed from sync (signed notice; setting)
        api._licence.on_plan_change.append(api._sync.plan_changed)  # Pro-only: follow licence changes
        try:
            from ..browser_bridge import ensure_packaged_registration

            ensure_packaged_registration()
        except Exception:  # noqa: BLE001 - logged; the Connections page can repair it
            _log.warning("Browser bridge registration failed", exc_info=True)
        host.start_integrations()
        tray = getattr(host, "tray", None)
        if background and not getattr(tray, "available", False):
            host.show_main_window()  # no tray to come back from: never stay invisible

    scrub_webview2_environment()
    webview.start(on_start, window, gui="edgechromium", debug=False,  # type: ignore[arg-type]  # one arg, passed as is
                  private_mode=True, http_server=True)
