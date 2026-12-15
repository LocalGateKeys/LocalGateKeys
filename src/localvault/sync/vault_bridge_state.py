"""Sync group state stored with the vault (re-exported by vault_bridge)."""
from __future__ import annotations

import base64
import binascii
import contextlib
import copy
import dataclasses
import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, cast

from localvault.module_lookup import ModuleLookup

from ..updates import canonical_json
from .engine import is_valid_id
from .pairing import DeviceIdentity, PairingError, check_device_name
from .removal_records import MAX_RECORD_BYTES, MAX_RECORD_SIGNERS, MAX_RECORDS
from .rotation_note import MAX_NOTE_BYTES
from .vault_bridge_entries import _check_lease
from .vault_bridge_types import _MAX_INT53, _MAX_INT63, BridgeError

if TYPE_CHECKING:
    from . import vault_bridge as _bridge
else:  # looked up on vault_bridge when used, so a monkeypatched vault_bridge.<name> reaches this code
    _bridge = ModuleLookup("localvault.sync.vault_bridge")


# --- sync group state --------------------------------------------------------------------

MAX_GROUP_ID = 128
MAX_PEERS_SEEN = 64
MAX_LAN_PEERS = 16
MAX_LAN_PEER_BYTES = 16 * 1024
MAX_FOLDER_PATH = 32_768
MAX_INSTALL_ID = 128
MAX_MEMBERS_SEEN = 64
SYNC_GROUP_VERSION = 1
MAX_STORED_KEYRING_BYTES = 256 * 1024
_OPTIONAL_GROUP_KEYS = frozenset({"own_counter", "peer_digests", "members_epoch", "members", "keyring",
                                  "hello_counter", "lan_removed", "unacked_members", "view_signers",
                                  "peer_generations", "rollback_suspected", "witness_peers",
                                  "witness_counters", "attachment_peers", "peer_synced_at", "collection_peers",
                                  "heir_peers", "removals", "rekey_peers", "record_signers",
                                  "rotation_note", "note_bound", "cloud_lag_since", "peer_nicknames",
                                  "icon_peers"})
_IDENTITY_KEYS = frozenset({"device_id", "signing_private", "exchange_private"})


def _is_public_key_b64(value: Any) -> bool:
    """True for standard base64 (with padding, canonical) of exactly 32 bytes."""
    if not isinstance(value, str) or len(value) != 44:
        return False
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return False
    return len(raw) == 32 and base64.b64encode(raw).decode("ascii") == value


def _is_record_b64(value: Any) -> bool:
    """True for canonical standard base64 of 1..``MAX_RECORD_BYTES`` bytes (a stored removal record)."""
    if not isinstance(value, str) or not value or len(value) > (MAX_RECORD_BYTES + 2) // 3 * 4:
        return False
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return False
    return 0 < len(raw) <= MAX_RECORD_BYTES and base64.b64encode(raw).decode("ascii") == value


def _text(value: Any, name: str, limit: int) -> str:
    if not isinstance(value, str) or not value or len(value) > limit or "\x00" in value:
        raise BridgeError(f"Sync {name} is malformed")
    return value


def _json_safe(value: Any, depth: int = 0) -> None:
    if depth > 16:
        raise BridgeError("Sync LAN peer is nested too deeply")
    if value is None or isinstance(value, (bool, str, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise BridgeError("Sync LAN peer holds a non-finite number")
        return
    if isinstance(value, list):
        for v in value:
            _json_safe(v, depth + 1)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise BridgeError("Sync LAN peer keys must be text")
            _json_safe(v, depth + 1)
        return
    raise BridgeError("Sync LAN peer holds an unsupported value")


@dataclass(frozen=True)
class SyncGroupState:
    """This device's sync group membership, stored in ``payload["sync_group"]``.

    ``device_identity`` is ``DeviceIdentity.protected_dict()``; ``last_seen``
    maps peer device ids to the highest device-file counter accepted from them
    and ``peer_digests`` to the sha256 hex of that accepted file (same counter,
    different bytes is a suspicious rewrite).  ``own_counter`` is the last
    counter this device reserved for its own file; it is persisted before the
    file is written, so a crash never reuses one.  ``members`` are the keyring
    member ids seen at ``members_epoch`` (a member that disappears without a
    rotation is reported).  ``keyring`` holds the bytes of the last keyring
    this device accepted; the folder transport writes it back when the folder
    shows an older or tampered keyring of the same group (never over another
    group's keyring or a competing rotation).  ``hello_counter`` is the last LAN
    session-hello counter this device used (persisted before the hello is sent).
    ``lan_removed`` is True once a Wi-Fi peer was removed from ``lan_peers``
    since the group key last changed: that peer still holds ``key``, so a cloud
    folder added later must not be protected by it (audit M9).
    ``unacked_members`` are keyring member ids that appeared without this
    device adding them and that the user has not acknowledged yet (audit M10);
    they are reported as ``member-added`` on every folder run.
    ``view_signers`` maps a device id to the base64 Ed25519 public key whose
    signature its view files carry (audit M-7): this device's own key once it
    wrote a signed view, and each peer's key once a signed view of it verified
    (trust on first use within an epoch).  A pinned peer's view must carry a
    valid signature by that key; adopting a new epoch keeps only the own entry.
    Rollback witnesses (2026-10-29, ``witness.py``): ``peer_generations`` maps
    a peer id to the highest vault generation it published; ``rollback_suspected``
    is the highest generation of THIS vault a peer has seen above our own (0 =
    none; sticky until acknowledged); ``witness_peers`` are peer ids that showed
    support for view format 2 (a format-2 view, a witness file or a LAN witness
    message).  ``witness_counters`` maps a folder peer to the view counter of
    the last view whose generation this device saw (format 2 or a matching
    witness file); a newer view of a witnessing peer without one is reported
    as ``witness-missing`` after a grace run.  A folder device writes format-2 views only once every other
    member is listed; a LAN device writes one to a peer only once it is listed.
    The thirteen newer fields are optional in stored form; the last seven are written
    only when they differ from their defaults, so an older version still reads
    an unaffected state (one that holds ``view_signers`` is refused by a version
    from before 2026-10-24, one that holds a witness field by a version from
    before 2026-10-29).
    """

    group_id: str
    epoch: int
    key: bytes = field(repr=False)
    device_identity: Mapping[str, str] = field(repr=False)
    last_seen: Mapping[str, int] = field(default_factory=dict)
    folder_path: str | None = None
    lan_peers: tuple[Mapping[str, Any], ...] = ()
    install_id: str | None = None
    own_counter: int = 0
    peer_digests: Mapping[str, str] = field(default_factory=dict)
    members_epoch: int | None = None
    members: tuple[str, ...] = ()
    keyring: bytes | None = field(default=None, repr=False)
    hello_counter: int = 0
    lan_removed: bool = False
    unacked_members: tuple[str, ...] = ()
    view_signers: Mapping[str, str] = field(default_factory=dict)
    peer_generations: Mapping[str, int] = field(default_factory=dict)
    rollback_suspected: int = 0
    witness_peers: tuple[str, ...] = ()
    witness_counters: Mapping[str, int] = field(default_factory=dict)
    #: Wi-Fi peers that answered a ``blob-get`` (attachment sync, 2026-10-29): they get documents.
    attachment_peers: tuple[str, ...] = ()
    #: Wi-Fi peers that answered ``heir-hello`` (sub-plan 08): they get the emergency access plan.
    heir_peers: tuple[str, ...] = ()
    #: Per-device "last synced" time (UX workstream 6, Android ``PeerSyncedAt``): peer id -> unix
    #: seconds when this device last accepted that peer's newer data (a newer folder view, or a
    #: Wi-Fi merge that changed records).  Local only: never sent; written only when non-empty.
    peer_synced_at: Mapping[str, int] = field(default_factory=dict)
    #: Wi-Fi peers that answered a ``features`` message with ``collections`` (sub-plan 07 Task 4):
    #: personal collection states are exchanged with them.  Written only when non-empty.
    collection_peers: tuple[str, ...] = ()
    #: Removal records v2 this device accepted (``removal_records.py``), standard base64 of the record
    #: bytes, in the order they were accepted (the oldest first).  Permanent; written only when non-empty.
    removals: tuple[str, ...] = ()
    #: Wi-Fi peers that sent the ``features`` entry ``removal-v2`` (they read removal records and the key
    #: handover over Wi-Fi).  Written only when non-empty.
    rekey_peers: tuple[str, ...] = ()
    #: Wi-Fi peers that sent the ``features`` entry ``icons`` (custom item icons, contract 2026-11-30 I4): icon
    #: states are exchanged with them.  Written only when non-empty.
    icon_peers: tuple[str, ...] = ()
    #: The first record-signing key seen per keyring member (device id -> standard base64 of the raw
    #: Ed25519 key): a member is a trusted signer of removal records only while its keyring key equals
    #: its pin (``removal_records.trusted_signers``).  Written only when non-empty.
    record_signers: Mapping[str, str] = field(default_factory=dict)
    #: The verified rotation note (``rotation_note.py``) of the epoch this device holds: the key is handed
    #: on over Wi-Fi only with it.  May be stale (another epoch); checked when used.  Written when set.
    rotation_note: bytes | None = field(default=None, repr=False)
    #: True when ``rotation_note`` came together with its epoch's key: this device's own rotation, the
    #: folder run that moved it to that epoch, or an accepted Wi-Fi ``key-update``.  Only such a note may
    #: refuse records (``removal_records.bound_note``); a note found later at an epoch this device already
    #: held may have been written by anyone holding that key (security re-review R3-C1) and only gates
    #: the Wi-Fi handover.  Written only when True.
    note_bound: bool = False
    #: Unix seconds since the folder key file has been one epoch behind the held one (cloud lag), 0 when
    #: not.  Written only when non-zero.
    cloud_lag_since: int = 0
    #: Nicknames the user gave the other devices on this device (device id -> name, ``check_device_name``
    #: rules).  Local only: never written to the cloud folder, never synced, never sent; dropped with a
    #: removed device.  Written only when non-empty.
    peer_nicknames: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _text(self.group_id, "group id", MAX_GROUP_ID)
        if isinstance(self.epoch, bool) or not isinstance(self.epoch, int) or not 1 <= self.epoch <= _MAX_INT53:
            raise BridgeError("Sync epoch is malformed")
        if not isinstance(self.key, bytes) or len(self.key) != 32:
            raise BridgeError("Sync group key is malformed")
        identity = self.device_identity
        if not isinstance(identity, Mapping) or set(identity) != _IDENTITY_KEYS:
            raise BridgeError("Sync device identity is malformed")
        try:
            DeviceIdentity.from_protected_dict(identity)
        except PairingError as exc:
            raise BridgeError(f"Sync device identity is malformed: {exc}") from None
        object.__setattr__(self, "device_identity", dict(identity))
        seen = self.last_seen
        if not isinstance(seen, Mapping) or len(seen) > MAX_PEERS_SEEN:
            raise BridgeError("Sync last-seen counters are malformed")
        for dev, counter in seen.items():
            _text(dev, "peer device id", 128)
            if "|" in dev or isinstance(counter, bool) or not isinstance(counter, int) \
                    or not 0 <= counter <= _MAX_INT63:
                raise BridgeError("Sync last-seen counters are malformed")
        object.__setattr__(self, "last_seen", dict(sorted(seen.items())))
        if self.folder_path is not None:
            _text(self.folder_path, "folder path", MAX_FOLDER_PATH)
        peers = self.lan_peers
        if isinstance(peers, (str, bytes, Mapping)) or not hasattr(peers, "__iter__"):
            raise BridgeError("Sync LAN peers are malformed")
        peers = tuple(peers)
        if len(peers) > MAX_LAN_PEERS:
            raise BridgeError("Sync LAN peers exceed their bound")
        for peer in peers:
            if not isinstance(peer, Mapping):
                raise BridgeError("Sync LAN peers are malformed")
            _json_safe(dict(peer))
            if len(canonical_json(dict(peer))) > MAX_LAN_PEER_BYTES:
                raise BridgeError("Sync LAN peer is too large")
        object.__setattr__(self, "lan_peers", tuple(copy.deepcopy(dict(p)) for p in peers))
        if self.install_id is not None:
            _text(self.install_id, "install id", MAX_INSTALL_ID)
        if type(self.own_counter) is not int or not 0 <= self.own_counter <= _MAX_INT53:
            raise BridgeError("Sync own counter is malformed")
        digests = self.peer_digests
        if not isinstance(digests, Mapping) or len(digests) > MAX_PEERS_SEEN:
            raise BridgeError("Sync peer digests are malformed")
        for dev, digest in digests.items():
            if (not is_valid_id(dev) or not isinstance(digest, str) or len(digest) != 64
                    or any(ch not in "0123456789abcdef" for ch in digest)):
                raise BridgeError("Sync peer digests are malformed")
        object.__setattr__(self, "peer_digests", dict(sorted(digests.items())))
        if self.members_epoch is not None and (type(self.members_epoch) is not int
                                               or not 1 <= self.members_epoch <= _MAX_INT53):
            raise BridgeError("Sync member epoch is malformed")
        members = self.members
        if isinstance(members, (str, bytes, Mapping)) or not hasattr(members, "__iter__"):
            raise BridgeError("Sync members are malformed")
        members = tuple(members)
        if (len(members) > MAX_MEMBERS_SEEN or len(set(members)) != len(members)
                or not all(is_valid_id(m) for m in members)):
            raise BridgeError("Sync members are malformed")
        if members and self.members_epoch is None:
            raise BridgeError("Sync members need an epoch")
        object.__setattr__(self, "members", tuple(sorted(members)))
        if type(self.hello_counter) is not int or not 0 <= self.hello_counter <= _MAX_INT63:
            raise BridgeError("Sync hello counter is malformed")
        if self.keyring is not None and (not isinstance(self.keyring, bytes) or not self.keyring
                                         or len(self.keyring) > MAX_STORED_KEYRING_BYTES):
            raise BridgeError("Sync stored keyring is malformed")
        if type(self.lan_removed) is not bool:
            raise BridgeError("Sync LAN removal flag is malformed")
        unacked = self.unacked_members
        if isinstance(unacked, (str, bytes, Mapping)) or not hasattr(unacked, "__iter__"):
            raise BridgeError("Sync unacknowledged members are malformed")
        unacked = tuple(unacked)
        if (len(unacked) > MAX_MEMBERS_SEEN or len(set(unacked)) != len(unacked)
                or not all(is_valid_id(m) for m in unacked)):
            raise BridgeError("Sync unacknowledged members are malformed")
        object.__setattr__(self, "unacked_members", tuple(sorted(unacked)))
        signers = self.view_signers
        if not isinstance(signers, Mapping) or len(signers) > MAX_PEERS_SEEN + 1:
            raise BridgeError("Sync view signers are malformed")
        for dev, public in signers.items():
            if not is_valid_id(dev) or not _is_public_key_b64(public):
                raise BridgeError("Sync view signers are malformed")
        object.__setattr__(self, "view_signers", dict(sorted(signers.items())))
        gens = self.peer_generations
        if not isinstance(gens, Mapping) or len(gens) > MAX_PEERS_SEEN:
            raise BridgeError("Sync peer generations are malformed")
        for dev, gen in gens.items():
            if not is_valid_id(dev) or type(gen) is not int or not 0 <= gen <= _MAX_INT53:
                raise BridgeError("Sync peer generations are malformed")
        object.__setattr__(self, "peer_generations", dict(sorted(gens.items())))
        if type(self.rollback_suspected) is not int or not 0 <= self.rollback_suspected <= _MAX_INT53:
            raise BridgeError("Sync rollback suspicion is malformed")
        capable = self.witness_peers
        if isinstance(capable, (str, bytes, Mapping)) or not hasattr(capable, "__iter__"):
            raise BridgeError("Sync witness peers are malformed")
        capable = tuple(capable)
        if (len(capable) > MAX_PEERS_SEEN or len(set(capable)) != len(capable)
                or not all(is_valid_id(m) for m in capable)):
            raise BridgeError("Sync witness peers are malformed")
        object.__setattr__(self, "witness_peers", tuple(sorted(capable)))
        wc = self.witness_counters
        if not isinstance(wc, Mapping) or len(wc) > MAX_PEERS_SEEN:
            raise BridgeError("Sync witness counters are malformed")
        for dev, ctr in wc.items():
            if not is_valid_id(dev) or type(ctr) is not int or not 0 <= ctr <= _MAX_INT53:
                raise BridgeError("Sync witness counters are malformed")
        object.__setattr__(self, "witness_counters", dict(sorted(wc.items())))
        ap = self.attachment_peers
        if isinstance(ap, (str, bytes, Mapping)) or not hasattr(ap, "__iter__"):
            raise BridgeError("Sync attachment peers are malformed")
        ap = tuple(ap)
        if len(ap) > MAX_PEERS_SEEN or len(set(ap)) != len(ap) or not all(is_valid_id(m) for m in ap):
            raise BridgeError("Sync attachment peers are malformed")
        object.__setattr__(self, "attachment_peers", tuple(sorted(ap)))
        cp = self.collection_peers
        if isinstance(cp, (str, bytes, Mapping)) or not hasattr(cp, "__iter__"):
            raise BridgeError("Sync collection peers are malformed")
        cp = tuple(cp)
        if len(cp) > MAX_PEERS_SEEN or len(set(cp)) != len(cp) or not all(is_valid_id(m) for m in cp):
            raise BridgeError("Sync collection peers are malformed")
        object.__setattr__(self, "collection_peers", tuple(sorted(cp)))
        ip = self.icon_peers
        if isinstance(ip, (str, bytes, Mapping)) or not hasattr(ip, "__iter__"):
            raise BridgeError("Sync icon peers are malformed")
        ip = tuple(ip)
        if len(ip) > MAX_PEERS_SEEN or len(set(ip)) != len(ip) or not all(is_valid_id(m) for m in ip):
            raise BridgeError("Sync icon peers are malformed")
        object.__setattr__(self, "icon_peers", tuple(sorted(ip)))
        hp = self.heir_peers
        if isinstance(hp, (str, bytes, Mapping)) or not hasattr(hp, "__iter__"):
            raise BridgeError("Sync emergency access peers are malformed")
        hp = tuple(hp)
        if len(hp) > MAX_PEERS_SEEN or len(set(hp)) != len(hp) or not all(is_valid_id(m) for m in hp):
            raise BridgeError("Sync emergency access peers are malformed")
        object.__setattr__(self, "heir_peers", tuple(sorted(hp)))
        ps = self.peer_synced_at
        if not isinstance(ps, Mapping) or len(ps) > MAX_PEERS_SEEN:
            raise BridgeError("Sync peer times are malformed")
        for dev, at in ps.items():
            if not is_valid_id(dev) or type(at) is not int or not 0 <= at <= _MAX_INT53:
                raise BridgeError("Sync peer times are malformed")
        object.__setattr__(self, "peer_synced_at", dict(sorted(ps.items())))
        recs = self.removals
        if isinstance(recs, (str, bytes, Mapping)) or not hasattr(recs, "__iter__"):
            raise BridgeError("Sync removal records are malformed")
        recs = tuple(recs)
        if len(recs) > MAX_RECORDS or len(set(recs)) != len(recs) or not all(_is_record_b64(r) for r in recs):
            raise BridgeError("Sync removal records are malformed")
        object.__setattr__(self, "removals", recs)  # order kept: the first record per device wins
        rk = self.rekey_peers
        if isinstance(rk, (str, bytes, Mapping)) or not hasattr(rk, "__iter__"):
            raise BridgeError("Sync removal-v2 peers are malformed")
        rk = tuple(rk)
        if len(rk) > MAX_PEERS_SEEN or len(set(rk)) != len(rk) or not all(is_valid_id(m) for m in rk):
            raise BridgeError("Sync removal-v2 peers are malformed")
        object.__setattr__(self, "rekey_peers", tuple(sorted(rk)))
        pins = self.record_signers
        if not isinstance(pins, Mapping) or len(pins) > MAX_RECORD_SIGNERS:
            raise BridgeError("Sync record signers are malformed")
        for dev, key in pins.items():
            if not is_valid_id(dev) or not _is_public_key_b64(key):
                raise BridgeError("Sync record signers are malformed")
        object.__setattr__(self, "record_signers", dict(sorted(pins.items())))
        note = self.rotation_note
        if note is not None and (not isinstance(note, bytes) or not 1 <= len(note) <= MAX_NOTE_BYTES):
            raise BridgeError("Sync rotation note is malformed")
        if type(self.note_bound) is not bool:
            raise BridgeError("Sync rotation note binding is malformed")
        since = self.cloud_lag_since
        if type(since) is not int or not 0 <= since <= _MAX_INT53:
            raise BridgeError("Sync cloud-lag time is malformed")
        nicks = self.peer_nicknames
        if not isinstance(nicks, Mapping) or len(nicks) > MAX_PEERS_SEEN:
            raise BridgeError("Sync device nicknames are malformed")
        for dev, nick in nicks.items():
            if not is_valid_id(dev) or not isinstance(nick, str) or nick != nick.strip():
                raise BridgeError("Sync device nicknames are malformed")
            try:
                check_device_name(nick)
            except PairingError:
                raise BridgeError("Sync device nicknames are malformed") from None
        object.__setattr__(self, "peer_nicknames", dict(sorted(nicks.items())))

    def synced_with(self, peers: Any, now: int, limit: int = MAX_PEERS_SEEN) -> SyncGroupState:
        """This state with *peers* synced at *now* (the *limit* most recent peers kept)."""
        peers = [p for p in peers if p != self.device_id]
        if not peers:
            return self
        now = max(0, min(int(now), _MAX_INT53))
        times = {**self.peer_synced_at, **{p: now for p in peers}}
        if len(times) > limit:
            times = dict(sorted(times.items(), key=lambda kv: kv[1], reverse=True)[:limit])
        return dataclasses.replace(self, peer_synced_at=times)

    @property
    def device_id(self) -> str:
        return self.device_identity["device_id"]

    def identity(self) -> DeviceIdentity:
        return DeviceIdentity.from_protected_dict(self.device_identity)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "version": SYNC_GROUP_VERSION,
            "group_id": self.group_id,
            "epoch": self.epoch,
            "key": base64.b64encode(self.key).decode("ascii"),
            "device_identity": dict(self.device_identity),
            "last_seen": dict(self.last_seen),
            "folder_path": self.folder_path,
            "lan_peers": [copy.deepcopy(dict(p)) for p in self.lan_peers],
            "install_id": self.install_id,
            "own_counter": self.own_counter,
            "peer_digests": dict(self.peer_digests),
            "members_epoch": self.members_epoch,
            "members": list(self.members),
            "keyring": base64.b64encode(self.keyring).decode("ascii") if self.keyring is not None else None,
            "hello_counter": self.hello_counter,
        }
        if self.lan_removed:
            out["lan_removed"] = True
        if self.unacked_members:
            out["unacked_members"] = list(self.unacked_members)
        if self.view_signers:
            out["view_signers"] = dict(self.view_signers)
        if self.peer_generations:
            out["peer_generations"] = dict(self.peer_generations)
        if self.rollback_suspected:
            out["rollback_suspected"] = self.rollback_suspected
        if self.witness_peers:
            out["witness_peers"] = list(self.witness_peers)
        if self.witness_counters:
            out["witness_counters"] = dict(self.witness_counters)
        if self.attachment_peers:
            out["attachment_peers"] = list(self.attachment_peers)
        if self.heir_peers:
            out["heir_peers"] = list(self.heir_peers)
        if self.peer_synced_at:
            out["peer_synced_at"] = dict(self.peer_synced_at)
        if self.collection_peers:
            out["collection_peers"] = list(self.collection_peers)
        if self.removals:
            out["removals"] = list(self.removals)
        if self.rekey_peers:
            out["rekey_peers"] = list(self.rekey_peers)
        if self.icon_peers:
            out["icon_peers"] = list(self.icon_peers)
        if self.record_signers:
            out["record_signers"] = dict(self.record_signers)
        if self.rotation_note is not None:
            out["rotation_note"] = base64.b64encode(self.rotation_note).decode("ascii")
        if self.note_bound:
            out["note_bound"] = True
        if self.cloud_lag_since:
            out["cloud_lag_since"] = self.cloud_lag_since
        if self.peer_nicknames:
            out["peer_nicknames"] = dict(self.peer_nicknames)
        return out

    @classmethod
    def from_dict(cls, raw: Any) -> SyncGroupState:
        expected = {"version", "group_id", "epoch", "key", "device_identity", "last_seen",
                    "folder_path", "lan_peers", "install_id"}
        if (not isinstance(raw, Mapping) or not expected <= set(raw) <= expected | _OPTIONAL_GROUP_KEYS
                or raw["version"] != SYNC_GROUP_VERSION):
            raise BridgeError("Stored sync group state is malformed")
        if (not isinstance(raw["key"], str) or not isinstance(raw["lan_peers"], list)
                or not isinstance(raw.get("members", []), list)
                or not isinstance(raw.get("unacked_members", []), list)
                or not isinstance(raw.get("view_signers", {}), dict)
                or not isinstance(raw.get("peer_generations", {}), dict)
                or not isinstance(raw.get("witness_peers", []), list)
                or not isinstance(raw.get("witness_counters", {}), dict)
                or not isinstance(raw.get("attachment_peers", []), list)
                or not isinstance(raw.get("heir_peers", []), list)
                or not isinstance(raw.get("peer_synced_at", {}), dict)
                or not isinstance(raw.get("collection_peers", []), list)
                or not isinstance(raw.get("removals", []), list)
                or not isinstance(raw.get("rekey_peers", []), list)
                or not isinstance(raw.get("icon_peers", []), list)
                or not isinstance(raw.get("record_signers", {}), dict)
                or not isinstance(raw.get("peer_nicknames", {}), dict)
                or not isinstance(raw.get("rotation_note"), (str, type(None)))
                or not isinstance(raw.get("keyring"), (str, type(None)))):
            raise BridgeError("Stored sync group state is malformed")
        keyring = None
        if raw.get("keyring") is not None:
            try:
                keyring = base64.b64decode(raw["keyring"].encode("ascii"), validate=True)
            except (binascii.Error, UnicodeEncodeError, ValueError):
                raise BridgeError("Stored sync keyring is malformed") from None
        note = None
        if raw.get("rotation_note") is not None:
            try:
                note = base64.b64decode(raw["rotation_note"].encode("ascii"), validate=True)
            except (binascii.Error, UnicodeEncodeError, ValueError):
                raise BridgeError("Stored sync rotation note is malformed") from None
        try:
            key = base64.b64decode(raw["key"].encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError, ValueError):
            raise BridgeError("Stored sync group key is malformed") from None
        return cls(group_id=raw["group_id"], epoch=raw["epoch"], key=key,
                   device_identity=raw["device_identity"], last_seen=raw["last_seen"],
                   folder_path=raw["folder_path"], lan_peers=tuple(raw["lan_peers"]),
                   install_id=raw["install_id"], own_counter=raw.get("own_counter", 0),
                   peer_digests=raw.get("peer_digests", {}), members_epoch=raw.get("members_epoch"),
                   members=tuple(raw.get("members", [])), keyring=keyring,
                   hello_counter=raw.get("hello_counter", 0), lan_removed=raw.get("lan_removed", False),
                   unacked_members=tuple(raw.get("unacked_members", [])),
                   view_signers=raw.get("view_signers", {}),
                   peer_generations=raw.get("peer_generations", {}),
                   rollback_suspected=raw.get("rollback_suspected", 0),
                   witness_peers=tuple(raw.get("witness_peers", [])),
                   witness_counters=raw.get("witness_counters", {}),
                   attachment_peers=tuple(raw.get("attachment_peers", [])),
                   peer_synced_at=raw.get("peer_synced_at", {}),
                   collection_peers=tuple(raw.get("collection_peers", [])),
                   heir_peers=tuple(raw.get("heir_peers", [])),
                   removals=tuple(raw.get("removals", [])),
                   rekey_peers=tuple(raw.get("rekey_peers", [])),
                   icon_peers=tuple(raw.get("icon_peers", [])),
                   record_signers=raw.get("record_signers", {}), rotation_note=note,
                   note_bound=raw.get("note_bound", False), cloud_lag_since=raw.get("cloud_lag_since", 0),
                   peer_nicknames=raw.get("peer_nicknames", {}))


def load_sync_state(session: Any) -> SyncGroupState | None:
    """The stored sync group state, or None when this vault has not joined a group."""
    payload = session._require_typed_catalog()
    raw = payload.get("sync_group")
    if raw is None:
        return None
    return SyncGroupState.from_dict(raw)


def sync_only_save(session: Any) -> contextlib.AbstractContextManager[None]:
    """Saves inside skip the vault's rolling backup: they change only sync metadata.

    Delegates to ``VaultSession.sync_metadata_save``.  Only takes effect for a
    save that commits inside the block (an outer transaction commits later and
    keeps its backup).
    """
    return cast("contextlib.AbstractContextManager[None]", session.sync_metadata_save())


def epoch_reset_fields(state: SyncGroupState) -> dict[str, Any]:
    """Fields cleared when this device moves to a new epoch: per-peer counters, digests and signing keys.

    Only members of the new epoch can write files for it, so a counter or key forged by a
    member that the rotation removed no longer blocks anyone.  This device's own key stays.
    """
    own = {d: k for d, k in state.view_signers.items() if d == state.device_id}
    return {"last_seen": {}, "peer_digests": {}, "view_signers": own, "witness_counters": {}}


def _without_stale_nicknames(state: SyncGroupState) -> SyncGroupState:
    """*state* without the nicknames of devices that left the group (no longer a member or a live Wi-Fi peer)."""
    if not state.peer_nicknames:
        return state
    present = set(state.members) | {p.get("device_id") for p in state.lan_peers if p.get("revoked") is not True}
    present.discard(state.device_id)
    kept = {dev: nick for dev, nick in state.peer_nicknames.items() if dev in present}
    return state if len(kept) == len(state.peer_nicknames) else dataclasses.replace(state, peer_nicknames=kept)


def save_sync_state(session: Any, state: SyncGroupState) -> bool:
    """Store *state*; returns False (and writes nothing) when it equals the stored state.

    A real change is saved without a rolling backup (``sync_only_save``).
    """
    if not isinstance(state, SyncGroupState):
        raise BridgeError("Sync group state is malformed")
    state = _without_stale_nicknames(state)
    new = state.to_dict()
    if session._require_typed_catalog().get("sync_group") == new:
        return False
    with sync_only_save(session), session.transaction():
        session._require_typed_catalog()["sync_group"] = new
    return True


def set_peer_nickname(session: Any, lease: Any, device_id: str, nickname: str) -> bool:
    """Store *nickname* for another device of this group on this device only ("" clears it); whether it changed.

    The nickname lives in the encrypted vault (``SyncGroupState.peer_nicknames``) and is never written to the
    cloud folder, synced or sent.  Raises ``BridgeError`` when the vault holds no sync group, when *device_id*
    is this device or not a member or live Wi-Fi peer, or when *nickname* breaks the device-name rules.
    """
    _check_lease(session, lease)
    state = _bridge.load_sync_state(session)
    if state is None:
        raise BridgeError("This vault does not sync")
    present = set(state.members) | {p.get("device_id") for p in state.lan_peers if p.get("revoked") is not True}
    if not isinstance(device_id, str) or device_id == state.device_id or device_id not in present:
        raise BridgeError("That device is not in this sync group")
    text = nickname.strip() if isinstance(nickname, str) else None
    if text is None:
        raise BridgeError("Device nickname is malformed")
    names = dict(state.peer_nicknames)
    if text:
        try:
            names[device_id] = check_device_name(text)
        except PairingError:
            raise BridgeError("Device nickname is malformed") from None
    else:
        names.pop(device_id, None)
    if names == dict(state.peer_nicknames):
        return False
    _check_lease(session, lease)
    return save_sync_state(session, dataclasses.replace(state, peer_nicknames=names))


def acknowledge_vault_rollback(session: Any, lease: Any) -> bool:
    """The user confirmed this vault was restored on purpose (``vault-rollback``).

    Raises the vault's generation floor above every value a peer witnessed
    (``rollback_suspected + 1``) and clears ``rollback_suspected`` in the same
    save, so the next published generation is above the witnesses and the
    warning stops.  Returns False (and writes nothing) when nothing was suspected.
    """
    _check_lease(session, lease)
    state = _bridge.load_sync_state(session)
    if state is None or state.rollback_suspected <= 0:
        return False
    session.raise_generation_floor(min(state.rollback_suspected + 1, _MAX_INT53))
    _check_lease(session, lease)
    save_sync_state(session, dataclasses.replace(state, rollback_suspected=0))
    return True


def forget_peer_generation(session: Any, lease: Any, peer_id: str) -> bool:
    """The user dismissed ``peer-vault-rollback`` for *peer_id*: accept its older copy.

    Drops the remembered generation of that peer, so its next view is
    remembered as it is and no longer reported.  Returns whether one was dropped.
    """
    _check_lease(session, lease)
    state = _bridge.load_sync_state(session)
    if state is None or not isinstance(peer_id, str):
        return False
    # The unlock session's in-memory generations are merged over the stored ones (never lowered), so the
    # peer must go from there too, or the next run brings the old value back and the warning returns.
    from . import witness_memory

    mem = witness_memory.memory(session, state.group_id, state.device_id)
    in_memory = mem is not None and mem.generations.pop(peer_id, None) is not None
    if mem is not None:
        mem.saved_at.pop(peer_id, None)
    if peer_id not in state.peer_generations:
        return in_memory
    left = {k: v for k, v in state.peer_generations.items() if k != peer_id}
    _check_lease(session, lease)
    save_sync_state(session, dataclasses.replace(state, peer_generations=left))
    return True


def clear_sync_state(session: Any, *, keep: _bridge.KeptIdentity | None = None) -> None:
    """Drop the sync group; with *keep*, store it as the kept identity in the same save (Leave)."""
    from .removal import forget_session_watch

    forget_session_watch(session)  # a device that left must never be erased by a later removal notice
    payload = session._require_typed_catalog()
    if "sync_group" in payload or keep is not None:
        with session.transaction():
            payload = session._require_typed_catalog()
            payload.pop("sync_group", None)
            if keep is not None:
                payload[_bridge.KEPT_IDENTITY_KEY] = keep.to_dict()  # replaces any earlier one: at most one per vault
