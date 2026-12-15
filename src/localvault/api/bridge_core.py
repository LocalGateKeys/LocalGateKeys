"""Api's constructor and private helpers, shared by the page call mixins (bridge_*). Mixed into ``bridge.Api``."""
from __future__ import annotations

from typing import Any

from ..i18n import t
from .bridge_common import (
    _BACKUP_PASSWORD_LIMIT as _BACKUP_PASSWORD_LIMIT,
)
from .bridge_common import (  # noqa: F401 (re-exported: callers and tests use bridge.<name>)
    MAX_PASSWORD_LENGTH as MAX_PASSWORD_LENGTH,
)
from .bridge_common import (
    PageSecret as PageSecret,
)
from .bridge_common import (
    WindowOps as WindowOps,
)
from .bridge_common import (
    _dict as _dict,
)
from .bridge_common import (
    _ids as _ids,
)
from .bridge_common import (
    _int as _int,
)
from .bridge_common import (
    _NoDialogs as _NoDialogs,
)
from .bridge_common import (
    _nothing as _nothing,
)
from .bridge_common import (
    _optional_text as _optional_text,
)
from .bridge_common import (
    _ref as _ref,
)
from .bridge_common import (
    _secret as _secret,
)
from .bridge_common import (
    _text as _text,
)
from .result import ApiError


class _ApiCore:
    def __init__(self, controller: Any, port: Any, window_ops: WindowOps, *, glass: bool = False,
                 dialogs: Any = None) -> None:
        from ..app.home import HomeService
        from ..app.login_editor import LoginEditorService
        from ..app.secrets import SecretService
        from ..app.tools import GeneratorService, PaletteService
        from ..password_tools import generate_from_preferences

        self._controller = controller
        self._port = port
        self._window_ops = window_ops
        self._glass = glass
        self._home = HomeService(controller)
        self._secrets = SecretService(controller, port)
        # The quick-search palette window asks its own questions (master password for a strict login).
        palette_port = port.surface_view("palette") if hasattr(port, "surface_view") else port
        self._palette_secrets = SecretService(controller, palette_port)
        # Set by the app: hide the palette (and cancel its prompts), hide or show its window only,
        # and the window the palette was opened over.
        self._palette_hide: Any = None
        self._palette_hide_window: Any = None
        self._palette_show_again: Any = None
        self._palette_target: Any = None
        self._editor = LoginEditorService(
            controller, port, generate=lambda: generate_from_preferences(controller.settings.generator_preferences))
        self._generator = GeneratorService(controller, port)
        self._palette = PaletteService(controller)
        from ..app.documents import DocumentService
        from ..app.login_extras import LoginExtrasService
        from ..app.trash import TrashService
        from ..app.typed import TypedService

        self._typed = TypedService(controller, port)
        self._documents = DocumentService(controller, port, dialogs or _NoDialogs())
        self._trash = TrashService(controller, port)
        self._extras = LoginExtrasService(controller, port, self._editor)
        from ..app.qr_accounts import QrAccountsService
        from ..app.qr_import import QrImportService

        self._qr_accounts = QrAccountsService(
            controller, self._editor, port,
            generate=lambda: generate_from_preferences(controller.settings.generator_preferences))
        self._qr = QrImportService(controller, self._editor, self._extras, emit=controller._bus.emit,
                                   accounts=self._qr_accounts)
        self._dialogs = dialogs or _NoDialogs()
        self._security: Any = None  # the SecurityService, created in _stage4
        self._stage4()

    def _changed(self) -> None:
        self._controller._bus.emit("items.changed", {})

    # --------------------------------------------------------------- security
    def _stage4(self) -> None:
        if getattr(self, "_security", None) is not None:
            return
        from ..app.health import HealthService
        from ..app.lockmodes import LockModes
        from ..app.master import MasterService
        from ..app.recovery import RecoveryWebService
        from ..app.security import SecurityService

        bus = self._controller._bus
        self._security = SecurityService(self._controller, self._home)
        self._health = HealthService(self._controller, self._port, self._home, bus)
        self._security.agent_exposed = lambda session: len(self._health._agent_exposures(session))
        self._master = MasterService(self._controller, self._port)
        from ..app.factors import FactorService

        # Key file / YubiKey (Settings › Unlocking, the unlock screen); its YubiKey responder also serves backups.
        self._factors = FactorService(self._controller, self._port, self._dialogs, bus=bus)
        self._recovery = RecoveryWebService(self._controller, self._port, self._dialogs,
                                            yubikey=self._factors.responder)
        self._lockmodes = LockModes(self._controller)
        from ..app.schedule import ScheduleRunner

        self._schedule = ScheduleRunner(self._controller, bus)
        from ..app.unlock_methods import FaceService, HelloService, SecurityKeyService

        hwnd = getattr(self._window_ops, "hwnd", None)
        self._hello = HelloService(self._controller, self._port, hwnd=hwnd if callable(hwnd) else (lambda: None))
        self._face = FaceService(self._controller, self._port, bus)
        self._security_key = SecurityKeyService(self._controller, self._port,
                                                hwnd=hwnd if callable(hwnd) else (lambda: None))
        self._controller.hello_reauth = self._hello.reauthenticate
        from ..app.connections import ConnectionsService
        from ..app.licence import LicenceService
        from ..app.profiles import ProfilesService
        from ..app.settings import SettingsService
        from ..app.updates import UpdatesService

        self._settings = SettingsService(self._controller, self._port, bus, dialogs=self._dialogs,
                                         schedule=self._schedule)
        self._licence = LicenceService(self._controller, self._port, self._dialogs)
        self._updates = UpdatesService(self._controller, self._port)
        from ..app.rating import RatingService

        self._rating = RatingService(self._controller)
        from ..app.store_move import StoreMoveService

        self._store_move = StoreMoveService(self._controller)
        self._profiles = ProfilesService(self._controller, self._port, self._dialogs)
        from ..app.power_user import PowerUserService

        self._power = PowerUserService(self._controller, self._port, self._dialogs)
        self._connections = ConnectionsService(self._port, self._dialogs)
        from ..app.passkey_doctor import PasskeyDoctorService

        self._passkey_doctor = PasskeyDoctorService(lambda: self._controller.settings)
        from ..app.developer import DeveloperService

        self._developer = DeveloperService(self._controller, self._port)
        from ..app.secret_scan_service import SecretScanService

        self._secret_scan = SecretScanService(self._controller, self._port, bus)
        from ..app.device_removal import RemovalGuard
        from ..app.sync import SyncWebService

        self._removal = RemovalGuard(self._controller)
        self._sync = SyncWebService(self._controller, self._port, bus, self._dialogs,
                                    on_licence=self._licence.after_unlock, on_removal=self._removal.check_soon)
        from ..app.import_export import ExportService, ImportService
        from ..app.transfer_web import TransferService

        self._imports = ImportService(self._controller, self._port, self._dialogs, bus)
        self._exports = ExportService(self._controller, self._port, self._dialogs)
        self._transfer = TransferService(self._controller, self._port, self._dialogs)
        from ..app.share_web import ShareService

        self._share = ShareService(self._controller, self._port, self._dialogs)
        # Feature pack 2026-11-15: access rules, item history, travel mode, clean up, privacy proof, auto-type.
        from ..app.auto_type_service import AutoTypeService
        from ..app.feature_pack import (
            AccessRulesService,
            HygieneService,
            ItemHistoryService,
            TravelService,
        )
        from ..app.privacy_page import PrivacyProofService

        self._access = AccessRulesService(self._controller, self._port, self._extras)
        self._item_history = ItemHistoryService(self._controller, self._port)
        self._travel = TravelService(self._controller, self._port)
        self._hygiene = HygieneService(self._controller, self._port)
        self._privacy = PrivacyProofService(self._controller, self._port, self._dialogs)
        self._autotype = AutoTypeService(self._controller, self._port)
        from ..app.heir_service import HeirService

        # Emergency access (sub-plan 08): its heir-folder backup runs on the scheduled-backup timer.
        self._heir = HeirService(self._controller, self._port, self._dialogs, bus=bus)
        self._schedule.heir = self._heir
        from ..app.duress_service import DuressService

        # Duress password (sub-plan 08, Task 4): its look for other devices' markers runs on the same timer.
        self._duress = DuressService(self._controller, self._port, bus=bus)
        self._schedule.duress = self._duress
        from ..app.phone_backup_web import PhoneBackupService

        self._phone_backup = PhoneBackupService(self._controller, self._port, self._dialogs,
                                                on_licence=self._licence.after_unlock)
        from ..app.onboarding import OnboardingWebService
        from ..app.workspace import (
            ActivityService,
            CatalogService,
            CollectionsService,
            RemindersService,
        )

        self._reminders = RemindersService(self._controller, self._changed)
        self._activity = ActivityService(self._controller)
        self._collections = CollectionsService(self._controller, self._changed)
        from ..app.item_collections import ItemCollectionsService

        self._item_collections = ItemCollectionsService(self._controller, self._changed)
        from ..app.item_icon import ItemIconService

        self._item_icon = ItemIconService(self._controller, self._changed)
        from ..app.collection_share import CollectionShareService

        self._collection_share = CollectionShareService(self._controller, self._port, self._dialogs, sync=self._sync,
                                                        changed=self._changed)
        self._catalog = CatalogService(self._controller, self._port, self._changed)
        self._onboarding = OnboardingWebService(self._controller, self._recovery,
                                                apply_setting=self._settings.apply)

    # ------------------------------------------------- key file and YubiKey
    def _phrase_card(self, result: dict[str, Any]) -> dict[str, Any]:
        """Removing camera unlock for "Always ask" may replace the recovery phrase: shown once as a card."""
        phrase = result.pop("new_recovery_phrase", None)
        notes = result.pop("phrase_notes", None)
        if phrase:
            result["phrase_card"] = self._recovery.phrase_card(phrase, notes)
        return result

    def _start_autotype_watch(self, interval: float = 0.5) -> None:
        """Remember the last window in front that is not LocalGateKeys, while auto-type is on.

        Reads only the foreground window handle and its process (no keyboard hook, no clipboard), so
        "Type into the last window" knows where the user was before they clicked into the app.
        """
        import threading
        import time

        def loop() -> None:
            enabled, tick = False, 0
            while True:
                if tick % 8 == 0:
                    try:
                        enabled = bool(self._autotype.settings_get().get("enabled"))
                    except Exception:  # noqa: BLE001
                        enabled = False
                tick += 1
                if enabled:
                    self._autotype.note_foreground()
                time.sleep(interval)

        threading.Thread(target=loop, name="lgk-autotype-watch", daemon=True).start()

    # --------------------------------------------------------------- desktop
    def _desktop_service(self) -> Any:
        service = getattr(self, "_desktop", None)
        if service is None:
            raise ApiError("unavailable", t("bridge.desktopFillIsAvailableIn"))
        return service
