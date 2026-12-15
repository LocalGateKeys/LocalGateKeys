"""Page calls for sync, sharing and shared collections. Mixed into ``bridge.Api``."""
from __future__ import annotations

from contextlib import ExitStack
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
from .bridge_core import _ApiCore
from .result import ApiError, guarded, ok


class _SyncCalls(_ApiCore):

    @guarded
    def network_activity(self) -> dict[str, Any]:
        return ok(**self._security.network_activity())

    @guarded
    def connections_view(self) -> dict[str, Any]:
        return ok(**self._connections.view())

    @guarded
    def connections_repair(self) -> dict[str, Any]:
        return ok(**self._connections.repair())

    @guarded
    def connections_export(self) -> dict[str, Any]:
        return ok(**self._connections.export())

    # -------------------------------------------------------------------- sync
    @guarded
    def sync_view(self) -> dict[str, Any]:
        return ok(**self._sync.current_view())

    @guarded
    def sync_status(self) -> dict[str, Any]:
        return ok(**self._sync.status_summary())

    @guarded
    def sync_refresh(self) -> dict[str, Any]:
        return ok(**self._sync.refresh())

    @guarded
    def sync_now(self) -> dict[str, Any]:
        return ok(**self._sync.sync_now())

    @guarded
    def sync_acknowledge_members(self) -> dict[str, Any]:
        return ok(**self._sync.acknowledge_members())

    @guarded
    def sync_acknowledge_rollback(self) -> dict[str, Any]:
        return ok(**self._sync.acknowledge_rollback())

    @guarded
    def sync_dismiss_peer_rollback(self, device_id: str) -> dict[str, Any]:
        return ok(**self._sync.dismiss_peer_rollback(device_id))

    @guarded
    def sync_choose_folder(self) -> dict[str, Any]:
        return ok(**self._sync.choose_folder())

    # Sync and share passwords arrive as ``PageSecret`` holders (``bridge._SECRET_PARAMS``) and go on as
    # ``SecretText``, taken before any other argument is checked and wiped when the call returns.
    @guarded
    def sync_password_check(self, password: Any, confirm: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            secret = owned.enter_context(_secret(password, "password"))
            confirmation = owned.enter_context(_secret(confirm, "password"))
            return ok(**self._sync.password_check(secret, confirmation))

    @guarded
    def sync_create(self, token: Any, password: Any, confirm: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            secret = owned.enter_context(_secret(password, "password"))
            confirmation = owned.enter_context(_secret(confirm, "password"))
            return ok(**self._sync.create(_text(token, "folder", 64), secret, confirmation))

    @guarded
    def sync_join(self, token: Any, password: Any) -> dict[str, Any]:
        with _secret(password, "password") as secret:
            return ok(**self._sync.join(_text(token, "folder", 64), secret))

    @guarded
    def sync_setup_text(self, action: Any) -> dict[str, Any]:
        return ok(**self._sync.setup_text(_text(action, "action", 32)))

    @guarded
    def sync_folder_setup(self, action: Any, token: Any, password: Any, confirm: Any = "") -> dict[str, Any]:
        with ExitStack() as owned:
            secret = owned.enter_context(_secret(password, "password"))
            confirmation = owned.enter_context(_secret(confirm or "", "password"))
            return ok(**self._sync.folder_setup(_text(action, "action", 32), _text(token, "folder", 64), secret,
                                                confirmation))

    @guarded
    def sync_rotation_text(self) -> dict[str, Any]:
        return ok(**self._sync.rotation_text())

    @guarded
    def sync_change_password(self, password: Any, confirm: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            secret = owned.enter_context(_secret(password, "password"))
            confirmation = owned.enter_context(_secret(confirm, "password"))
            return ok(**self._sync.change_password(secret, confirmation))

    @guarded
    def sync_rename_device(self, device_id: Any, nickname: Any = "") -> dict[str, Any]:
        """A nickname for another device, kept on this PC only ("" = use the name the device sent)."""
        return ok(**self._sync.rename_device(_text(device_id, "device", 128), _text(nickname or "", "name", 256)))

    @guarded
    def sync_set_device_name(self, name: Any = "") -> dict[str, Any]:
        """This PC's "Device name" ("" = the computer's name)."""
        return ok(**self._sync.set_device_name(_text(name or "", "name", 256)))

    @guarded
    def sync_remove_info(self, card: Any) -> dict[str, Any]:
        return ok(**self._sync.remove_info(_text(card, "card", 16)))

    @guarded
    def sync_remove_device(self, card: Any, device_id: Any, lost: Any = False, password: Any = "",
                           confirm: Any = "") -> dict[str, Any]:
        """*lost* False: plain removal, no password; True: a lost or stolen device (new sync password)."""
        with ExitStack() as owned:
            secret = owned.enter_context(_secret(password or "", "password"))
            confirmation = owned.enter_context(_secret(confirm or "", "password"))
            if not isinstance(lost, bool):
                raise ApiError("invalid", t("bridge.invalid", name="lost"))
            return ok(**self._sync.remove_device(_text(card, "card", 16), _text(device_id, "device", 128), lost,
                                                 secret, confirmation))

    @guarded
    def sync_lost_device(self, card: Any, device_id: Any, password: Any = "", confirm: Any = "") -> dict[str, Any]:
        """Older page builds: ``sync_remove_device`` with *lost* True."""
        return self.sync_remove_device(card, device_id, True, password, confirm)

    @guarded
    def sync_orphans(self) -> dict[str, Any]:
        return ok(**self._sync.orphans())

    @guarded
    def sync_remove_orphans(self, ids: Any) -> dict[str, Any]:
        """Plain removal of unused members: no password."""
        return ok(**self._sync.remove_orphans(_ids(ids)))

    @guarded
    def sync_leave(self) -> dict[str, Any]:
        return ok(**self._sync.leave())

    @guarded
    def sync_reset(self) -> dict[str, Any]:
        return ok(**self._sync.reset())

    @guarded
    def sync_qr_show(self) -> dict[str, Any]:
        return ok(**self._sync.qr_show())

    @guarded
    def sync_qr_poll(self, offer_id: Any, decision: Any = None) -> dict[str, Any]:
        """Poll the shown QR offer; *decision* ``"accept"``/``"decline"`` first answers its Accept prompt."""
        offer = _text(offer_id, "offer", 128)
        if decision is not None:
            if decision not in ("accept", "decline"):
                raise ApiError("invalid", t("bridge.chooseAcceptOrDecline"))
            self._sync.qr_decide(offer, decision == "accept")
        return ok(**self._sync.qr_poll(offer))

    @guarded
    def sync_qr_copy(self, offer_id: Any) -> dict[str, Any]:
        return ok(**self._sync.qr_copy(_text(offer_id, "offer", 128)))

    @guarded
    def sync_qr_close(self, offer_id: Any) -> dict[str, Any]:
        return ok(**self._sync.qr_close(_text(offer_id, "offer", 128)))

    @guarded
    def sync_join_qr(self, text: Any) -> dict[str, Any]:
        return ok(**self._sync.join_qr(_text(text, "code", 8192)))

    @guarded
    def sync_find_again_qr(self, text: Any) -> dict[str, Any]:
        return ok(**self._sync.find_again_qr(_text(text, "code", 8192)))

    @guarded
    def sync_wifi_suggest(self) -> dict[str, Any]:
        return ok(**self._sync.wifi_suggest())

    @guarded
    def sync_wifi_enable(self, text: Any) -> dict[str, Any]:
        return ok(**self._sync.wifi_enable(_text(text, "address", 128)))

    @guarded
    def sync_wifi_disable(self) -> dict[str, Any]:
        return ok(**self._sync.wifi_disable())

    @guarded
    def sync_firewall_status(self) -> dict[str, Any]:
        return ok(**self._sync.firewall_status())

    @guarded
    def sync_firewall_allow(self) -> dict[str, Any]:
        return ok(**self._sync.firewall_allow())

    # ----------------------------------------------------------- share (UX 9)
    @guarded
    def share_start(self, ref: Any, expires_hours: Any = None, one_use: Any = False) -> dict[str, Any]:
        hours = expires_hours if type(expires_hours) is int else None
        return ok(**self._share.start(_ref(ref), expires_hours=hours, one_use=one_use is True))

    @guarded
    def share_save_file(self, handle: Any) -> dict[str, Any]:
        return ok(**self._share.save_file(_text(handle, "share", 64)))

    @guarded
    def share_qr(self, handle: Any) -> dict[str, Any]:
        return ok(**self._share.qr(_text(handle, "share", 64)))

    @guarded
    def share_cancel(self) -> dict[str, Any]:
        return ok(**self._share.cancel())

    @guarded
    def share_revoke(self, handle: Any) -> dict[str, Any]:
        return ok(**self._share.revoke(_text(handle or "", "share", 64)))

    @guarded
    def share_receive_file(self) -> dict[str, Any]:
        return ok(**self._share.receive_file())

    @guarded
    def share_receive_text(self, text: Any) -> dict[str, Any]:
        return ok(**self._share.receive_text(_text(text, t("bridge.sharedItem"), 300 * 1024)))

    @guarded
    def share_receive_qr_image(self, image: Any) -> dict[str, Any]:
        return ok(**self._share.receive_qr_image(_text(image, "image", 17 * 1024 * 1024)))

    @guarded
    def share_incoming(self) -> dict[str, Any]:
        return ok(**self._share.incoming())

    @guarded
    def share_preview(self, package_id: Any, code: Any) -> dict[str, Any]:
        return ok(**self._share.preview(_text(package_id, "item", 64), _text(code, "code", 200)))

    @guarded
    def share_save(self, package_id: Any, code: Any, mode: Any = "keep") -> dict[str, Any]:
        result = self._share.save(_text(package_id, "item", 64), _text(code, "code", 200), _text(mode, "mode", 16))
        if result.pop("changed", False):
            self._changed()
        return ok(**result)

    @guarded
    def share_reject(self, package_id: Any) -> dict[str, Any]:
        return ok(**self._share.reject(_text(package_id, "item", 64)))

    @guarded
    def collections_list(self) -> dict[str, Any]:
        return ok(**self._collections.list())

    @guarded
    def collections_create(self, name: Any, description: Any = "") -> dict[str, Any]:
        return ok(**self._collections.create(_text(name, "name", 128), _text(description or "", "description", 512)))

    @guarded
    def collections_rename(self, collection_id: Any, name: Any, description: Any = None) -> dict[str, Any]:
        return ok(**self._collections.rename(_text(collection_id, "collection", 128), _text(name, "name", 128),
                                             _optional_text(description, "description", 512)))

    @guarded
    def collections_archive(self, collection_id: Any) -> dict[str, Any]:
        return ok(**self._collections.archive(_text(collection_id, "collection", 128)))

    # ------------------------------------------------------- shared collections
    @guarded
    def collection_share_members(self, collection_id: Any) -> dict[str, Any]:
        return ok(**self._collection_share.view(_text(collection_id, "collection", 128)))

    @guarded
    def collection_share_choose_folder(self) -> dict[str, Any]:
        return ok(**self._collection_share.choose_folder())

    @guarded
    def collection_share_create(self, collection_id: Any, token: Any, password: Any, confirm: Any,
                                can_edit: Any = False, name: Any = "") -> dict[str, Any]:
        with ExitStack() as owned:
            secret = owned.enter_context(_secret(password, "password"))
            confirmation = owned.enter_context(_secret(confirm, "password"))
            if not isinstance(can_edit, bool):
                raise ApiError("invalid", t("bridge.invalid", name="can_edit"))
            return ok(**self._collection_share.create(
                _text(collection_id, "collection", 128), _text(token, "folder", 64), secret, confirmation,
                can_edit, _text(name or "", "name", 128)))

    @guarded
    def collection_share_join(self, token: Any, password: Any, name: Any = "") -> dict[str, Any]:
        with _secret(password, "password") as secret:
            return ok(**self._collection_share.join(_text(token, "folder", 64), secret,
                                                    _text(name or "", "name", 128)))

    @guarded
    def collection_share_rejoin(self, collection_id: Any, password: Any, name: Any = "") -> dict[str, Any]:
        with _secret(password, "password") as secret:
            return ok(**self._collection_share.rejoin(_text(collection_id, "collection", 128), secret,
                                                      _text(name or "", "name", 128)))

    @guarded
    def collection_share_approve(self, collection_id: Any, device_ids: Any) -> dict[str, Any]:
        return ok(**self._collection_share.approve(_text(collection_id, "collection", 128), _ids(device_ids)))

    @guarded
    def collection_share_remove_member(self, collection_id: Any, device_id: Any, password: Any,
                                       confirm: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            secret = owned.enter_context(_secret(password, "password"))
            confirmation = owned.enter_context(_secret(confirm, "password"))
            return ok(**self._collection_share.remove(
                _text(collection_id, "collection", 128), _text(device_id, "device", 128), secret, confirmation))

    @guarded
    def collection_share_upgrade(self, collection_id: Any, password: Any, confirm: Any) -> dict[str, Any]:
        with ExitStack() as owned:
            secret = owned.enter_context(_secret(password, "password"))
            confirmation = owned.enter_context(_secret(confirm, "password"))
            return ok(**self._collection_share.upgrade(_text(collection_id, "collection", 128), secret,
                                                       confirmation))

    @guarded
    def collection_share_leave(self, collection_id: Any) -> dict[str, Any]:
        return ok(**self._collection_share.leave(_text(collection_id, "collection", 128)))

    @guarded
    def collection_share_forget_link(self, collection_id: Any) -> dict[str, Any]:
        return ok(**self._collection_share.forget_link(_text(collection_id, "collection", 128)))
