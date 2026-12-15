"""Field-level three-way merge of two concurrent live states (contract 2026-12-01, sections F4.3-F4.7).

Pure: no I/O, no clocks.  ``engine.merge`` calls it only for two live states of namespace ``entry`` or
``item``; the Kotlin and Swift engines implement exactly these rules and ``tests/vectors/sync/field_merge.json``
is the referee.

* ``meet(a, b)``: per device the smaller counter, zero entries dropped, sorted keys.
* ``find_base(candidates, va, vb)``: the one live wrapper held at exactly ``meet(va, vb)``; None when the meet
  is empty, when no candidate is at the meet, or when two different contents are (ambiguous).
* ``field_merge(base, local, remote, winner)``: the merged wrapper and whether a unit clashed, or None when the
  three wrappers cannot be merged unit by unit (today's rule applies then).
* ``metadata_merge(local, remote, winner)``: the reconciled wrapper of two versions that differ only in
  ``updated_at`` / ``created_at``, else None.

Units (F4.4)
------------
A unit is what merges as one value.  ``ABSENT`` (key missing) differs from ``null``; two values are equal
when their canonical JSON is.  A key the table does not list makes the three wrappers not mergeable.

* Wrapper: ``ns`` must match, ``schema`` (1 or 2 on both sides) and ``updated_at`` are recomputed;
  ``attachment`` only on a document (``ns`` ``item``, kind ``document``), with ``payload.attachment_id`` the
  unit ``file``.
* Record, both namespaces: ``id`` and ``kind`` equal in all three; ``created_at`` / ``updated_at`` are
  metadata (min / max); ``tags`` a set; ``favorite`` a scalar.
* Entry: ``label``, ``username``, ``password``, ``notes``, ``totp``, ``recovery_codes`` scalars;
  ``custom_fields`` rows by name; ``password_history`` history rows; ``policy.<key>`` each a scalar;
  ``scope.ai_agents``, ``scope.access`` and ``scope.binding`` (the rest of ``scope`` as one object) scalars.
  When ``policy`` (or ``scope``) is present and not an object in any of the three, the whole key is one
  scalar unit in all three.
* Item: ``title`` and ``collection_ids`` scalars; ``payload`` must be an object in all three, cut per key:
  ``fields`` rows by name (every kind); card ``number``/``brand``/``last4``, bank account
  ``account_number``/``number_format``, SSH key ``private_key``/``public_key``/``passphrase``/``fingerprint``/
  ``key_format`` and a passkey's every key but ``notes``, ``template_id`` and ``fields`` are one group unit
  each (the object of the keys present, ``ABSENT`` when none is); a document's ``attachment_id`` is ``file``;
  every other key is ``payload.<key>``.

Merging one unit (F4.5): ``l == r`` -> ``l``; ``l == b`` -> ``r``; ``r == b`` -> ``l``; else a clash and the
rank winner's value.  Sets, rows by name and history rows follow the contract text; every rule depends on
which side is the rank winner, never on which side is local, so two devices merging one pair agree.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, TypeGuard

from localvault.updates import canonical_json

_MAX_INT53 = 2**53 - 1
#: Rows a merged ``password_history`` keeps (``vault.PASSWORD_HISTORY_READ_LIMIT``).
HISTORY_ROWS_KEPT = 10

_WRAPPER_KEYS = frozenset({"ns", "schema", "updated_at", "record"})
_COMMON_KEYS = frozenset({"id", "kind", "created_at", "updated_at", "tags", "favorite"})
_ENTRY_SCALARS = ("label", "username", "password", "notes", "totp", "recovery_codes")
_ENTRY_KEYS = _COMMON_KEYS | frozenset(_ENTRY_SCALARS) | frozenset(
    {"custom_fields", "password_history", "policy", "scope"})
_ITEM_KEYS = _COMMON_KEYS | frozenset({"title", "collection_ids", "payload"})
_SCOPE_OWN_UNITS = ("ai_agents", "access")
#: Group units of typed item payloads (kind -> keys); a passkey's group is computed (every key but these).
_GROUPS: dict[str, tuple[str, ...]] = {
    "card": ("number", "brand", "last4"),
    "bank_account": ("account_number", "number_format"),
    "ssh_key": ("private_key", "public_key", "passphrase", "fingerprint", "key_format"),
}
_PASSKEY_OUTSIDE_GROUP = frozenset({"notes", "template_id", "fields"})
DOCUMENT_KIND = "document"


class _Absent:
    """A key that is missing (distinct from ``null``)."""

    _instance: _Absent | None = None

    def __new__(cls) -> _Absent:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "ABSENT"


ABSENT: Any = _Absent()


class NotMergeable(Exception):
    """The three wrappers cannot be merged unit by unit: today's rule applies."""


def _canon(value: Any) -> bytes:
    return canonical_json(value)


def _eq(a: Any, b: Any) -> bool:
    if a is ABSENT or b is ABSENT:
        return a is b
    return _canon(a) == _canon(b)


def _is_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def rank_value(value: Any) -> int:
    """The engine's rank value of an ``updated_at``: an int in 0..2**53-1, else 0."""
    return value if _is_int(value) and 0 <= value <= _MAX_INT53 else 0


def canonical_vv(vv: Mapping[str, int]) -> dict[str, int]:
    """*vv* with zero entries dropped and sorted keys."""
    return {d: n for d, n in sorted(vv.items()) if n}


def meet(a: Mapping[str, int], b: Mapping[str, int]) -> dict[str, int]:
    """Per device the smaller counter of *a* and *b* (missing is 0), zero entries dropped, sorted keys."""
    return {d: n for d in sorted(set(a) | set(b)) if (n := min(a.get(d, 0), b.get(d, 0)))}


def find_base(candidates: Iterable[tuple[Mapping[str, int], Any]] | None, va: Mapping[str, int],
              vb: Mapping[str, int]) -> dict[str, Any] | None:
    """The one live wrapper among *candidates* held at exactly ``meet(va, vb)``, else None (F4.3).

    *candidates* are ``(vector, wrapper)`` pairs; a wrapper that is not an object (a tombstone) is ignored.
    No candidate at the meet, an empty meet, or two different contents at the meet: no base.
    """
    m = meet(va, vb)
    if not m:
        return None
    found: dict[bytes, dict[str, Any]] = {}
    for vv, wrapper in candidates or ():
        if not isinstance(wrapper, dict) or not isinstance(vv, Mapping):
            continue
        try:
            if canonical_vv(vv) != m:
                continue
            found[_canon(wrapper)] = wrapper
        except (TypeError, ValueError, RecursionError):
            continue
        if len(found) > 1:
            return None
    if len(found) != 1:
        return None
    return next(iter(found.values()))


# --- units ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Unit:
    name: str
    kind: str  # "scalar" | "set" | "rows" | "history"
    where: tuple[str, ...]  # how the value goes back: see _put
    values: tuple[Any, Any, Any]  # base, local, remote


def _get(container: Any, key: str) -> Any:
    return container[key] if isinstance(container, dict) and key in container else ABSENT


def _sub(values: tuple[Any, Any, Any], key: str) -> tuple[Any, Any, Any]:
    return (_get(values[0], key), _get(values[1], key), _get(values[2], key))


def _group(container: Any, keys: Iterable[str]) -> Any:
    if not isinstance(container, dict):
        return ABSENT
    out = {k: container[k] for k in keys if k in container}
    return out if out else ABSENT


def _object_mode(values: tuple[Any, Any, Any]) -> bool:
    """Whether a container key is cut into units: no one of the three holds a non-object there."""
    return all(v is ABSENT or isinstance(v, dict) for v in values)


def _units(wrappers: tuple[dict[str, Any], dict[str, Any], dict[str, Any]], ns: str, kind: str) -> list[_Unit]:
    records = tuple(w["record"] for w in wrappers)
    allowed = _ENTRY_KEYS if ns == "entry" else _ITEM_KEYS
    for record in records:
        if set(record) - allowed:
            raise NotMergeable
    units: list[_Unit] = []

    def add(name: str, merge_kind: str, where: tuple[str, ...], values: tuple[Any, Any, Any]) -> None:
        units.append(_Unit(name, merge_kind, where, values))

    rec = (records[0], records[1], records[2])
    add("tags", "set", ("record", "tags"), _sub(rec, "tags"))
    add("favorite", "scalar", ("record", "favorite"), _sub(rec, "favorite"))
    if ns == "entry":
        for key in _ENTRY_SCALARS:
            add(key, "scalar", ("record", key), _sub(rec, key))
        add("custom_fields", "rows", ("record", "custom_fields"), _sub(rec, "custom_fields"))
        add("password_history", "history", ("record", "password_history"), _sub(rec, "password_history"))
        policy = _sub(rec, "policy")
        if _object_mode(policy):
            for key in sorted({k for v in policy if isinstance(v, dict) for k in v}):
                add("policy." + key, "scalar", ("policy", key), _sub(policy, key))
        else:
            add("policy", "scalar", ("record", "policy"), policy)
        scope = _sub(rec, "scope")
        if _object_mode(scope):
            for key in _SCOPE_OWN_UNITS:
                add("scope." + key, "scalar", ("scope", key), _sub(scope, key))
            rest = tuple(_group(v, [k for k in v if k not in _SCOPE_OWN_UNITS]) if isinstance(v, dict) else ABSENT
                         for v in scope)
            add("scope.binding", "scalar", ("scope-group",), (rest[0], rest[1], rest[2]))
        else:
            add("scope", "scalar", ("record", "scope"), scope)
        return units
    add("title", "scalar", ("record", "title"), _sub(rec, "title"))
    add("collection_ids", "scalar", ("record", "collection_ids"), _sub(rec, "collection_ids"))
    payload = _sub(rec, "payload")
    if not all(isinstance(v, dict) for v in payload):
        raise NotMergeable
    keys = sorted({k for v in payload for k in v})
    grouped: tuple[str, ...] = ()
    if kind in _GROUPS:
        grouped = _GROUPS[kind]
    elif kind == "passkey":
        grouped = tuple(k for k in keys if k not in _PASSKEY_OUTSIDE_GROUP)
    if grouped:
        add("payload-group", "scalar", ("payload-group",),
            (_group(payload[0], grouped), _group(payload[1], grouped), _group(payload[2], grouped)))
    if kind == DOCUMENT_KIND:
        files = tuple({**({"attachment": w["attachment"]} if "attachment" in w else {}),
                       **({"attachment_id": p["attachment_id"]} if "attachment_id" in p else {})} or ABSENT
                      for w, p in zip(wrappers, payload, strict=True))
        add("file", "scalar", ("file",), (files[0], files[1], files[2]))
    for key in keys:
        if key in grouped or (kind == DOCUMENT_KIND and key == "attachment_id"):
            continue
        add("payload." + key, "rows" if key == "fields" else "scalar", ("payload", key), _sub(payload, key))
    return units


# --- merging one unit ----------------------------------------------------------------------------------


@dataclass
class _Ctx:
    winner: int  # 1 = local, 2 = remote (index into the values tuple)
    clash: bool = False
    history_dropped: bool = False


def _scalar(values: tuple[Any, Any, Any], ctx: _Ctx) -> Any:
    base, loc, rem = values
    if _eq(loc, rem):
        return loc
    if _eq(loc, base):
        return rem
    if _eq(rem, base):
        return loc
    ctx.clash = True
    return values[ctx.winner]


def _loser(ctx: _Ctx) -> int:
    return 2 if ctx.winner == 1 else 1


def _string_set(value: Any) -> bool:
    if value is ABSENT:
        return True
    return (isinstance(value, list) and all(isinstance(v, str) for v in value)
            and len(set(value)) == len(value))


def _set(values: tuple[Any, Any, Any], ctx: _Ctx) -> Any:
    if not all(_string_set(v) for v in values):
        return _scalar(values, ctx)
    base, loc, rem = (set() if v is ABSENT else set(v) for v in values)
    kept = {e for e in loc | rem if (e in loc and e in rem) or e not in base}
    win, lose = values[ctx.winner], values[_loser(ctx)]
    win_list = [] if win is ABSENT else list(win)
    lose_list = [] if lose is ABSENT else list(lose)
    out = [e for e in win_list if e in kept]
    out += [e for e in lose_list if e in kept and e not in win_list]
    if not out and win is ABSENT:
        return ABSENT
    return out


def _named_rows(value: Any) -> bool:
    if value is ABSENT:
        return True
    if not isinstance(value, list):
        return False
    names = []
    for row in value:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            return False
        names.append(row["name"])
    return len(set(names)) == len(names)


def _rows(values: tuple[Any, Any, Any], ctx: _Ctx) -> Any:
    if not all(_named_rows(v) for v in values):
        return _scalar(values, ctx)
    by_name = tuple({row["name"]: row for row in ([] if v is ABSENT else v)} for v in values)
    names = set(by_name[0]) | set(by_name[1]) | set(by_name[2])
    merged = {n: _scalar((by_name[0].get(n, ABSENT), by_name[1].get(n, ABSENT), by_name[2].get(n, ABSENT)), ctx)
              for n in sorted(names)}
    win, lose = values[ctx.winner], values[_loser(ctx)]
    order = [row["name"] for row in ([] if win is ABSENT else win)]
    order += [row["name"] for row in ([] if lose is ABSENT else lose) if row["name"] not in order]
    out = [merged[n] for n in order if merged.get(n, ABSENT) is not ABSENT]
    if not out and win is ABSENT:
        return ABSENT
    return out


def _distinct_rows(value: Any) -> bool:
    if value is ABSENT:
        return True
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        return False
    try:
        keys = [_canon(row) for row in value]
    except (TypeError, ValueError, RecursionError):
        return False
    return len(set(keys)) == len(keys)


def _history_key(row: dict[str, Any]) -> tuple[int, bytes]:
    changed = row.get("changed_at")
    return (-(changed if _is_int(changed) else 0), _canon(row))


def _history(values: tuple[Any, Any, Any], ctx: _Ctx) -> Any:
    if not all(_distinct_rows(v) for v in values):
        return _scalar(values, ctx)
    base, loc, rem = ({_canon(row): row for row in ([] if v is ABSENT else v)} for v in values)
    kept = [row for key, row in {**loc, **rem}.items() if (key in loc and key in rem) or key not in base]
    kept.sort(key=_history_key)
    if len(kept) > HISTORY_ROWS_KEPT:
        ctx.history_dropped = True
        kept = kept[:HISTORY_ROWS_KEPT]
    if not kept and values[ctx.winner] is ABSENT:
        return ABSENT
    return kept


_MERGERS = {"scalar": _scalar, "set": _set, "rows": _rows, "history": _history}


# --- the merge -----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class FieldMerge:
    """A field merge result: the merged wrapper and whether any unit clashed (a conflict copy is due)."""

    wrapper: dict[str, Any]
    clash: bool


def _side_ok(wrapper: Any, ns: str) -> bool:
    return (isinstance(wrapper, dict) and wrapper.get("ns") == ns and isinstance(wrapper.get("record"), dict))


def _keys_ok(wrapper: dict[str, Any], ns: str, kind: str) -> bool:
    allowed = _WRAPPER_KEYS | ({"attachment"} if ns == "item" and kind == DOCUMENT_KIND else frozenset())
    return _WRAPPER_KEYS <= set(wrapper) and not (set(wrapper) - allowed)


def _schema_ok(wrapper: dict[str, Any]) -> bool:
    schema = wrapper.get("schema")
    return _is_int(schema) and schema in (1, 2)


def _metadata(l_rec: dict[str, Any], r_rec: dict[str, Any], w_rec: dict[str, Any], key: str, pick: Any) -> Any:
    lv, rv = l_rec.get(key, ABSENT), r_rec.get(key, ABSENT)
    if _is_int(lv) and _is_int(rv):
        return pick(lv, rv)
    return w_rec.get(key, ABSENT)


def field_merge(base: Any, local: Any, remote: Any, winner: Any) -> FieldMerge | None:
    """Three-way merge of *local* and *remote* over *base* (F4.4-F4.6); None when not mergeable.

    *winner* is the rank winner's wrapper and must be *local* or *remote* (the same object or equal).
    """
    if not isinstance(local, dict):
        return None
    ns = local.get("ns")
    if ns not in ("entry", "item"):
        return None
    if not (_side_ok(base, ns) and _side_ok(local, ns) and _side_ok(remote, ns)):
        return None
    wrappers = (base, local, remote)
    records = tuple(w["record"] for w in wrappers)
    item_id, kind = records[1].get("id"), records[1].get("kind")
    if not isinstance(item_id, str) or not isinstance(kind, str):
        return None
    if any(r.get("id") != item_id or r.get("kind") != kind for r in records):
        return None
    if not all(_keys_ok(w, ns, kind) for w in wrappers):
        return None
    if not (_schema_ok(local) and _schema_ok(remote)):
        return None
    if winner is local or _eq(winner, local):
        win_index = 1
    elif winner is remote or _eq(winner, remote):
        win_index = 2
    else:
        return None
    try:
        units = _units((base, local, remote), ns, kind)
        ctx = _Ctx(win_index)
        merged = [(unit, _MERGERS[unit.kind](unit.values, ctx)) for unit in units]
    except NotMergeable:
        return None
    except (TypeError, ValueError, RecursionError):
        return None
    if ctx.history_dropped and not ctx.clash:
        return None
    w_rec = records[win_index]
    record: dict[str, Any] = {"id": item_id, "kind": kind}
    for key, pick in (("created_at", min), ("updated_at", max)):
        value = _metadata(records[1], records[2], w_rec, key, pick)
        if value is not ABSENT:
            record[key] = value
    containers: dict[str, dict[str, Any]] = {}
    for name in ("policy", "scope", "payload"):
        if isinstance(w_rec.get(name), dict) and not any(u.name == name for u, _v in merged):
            containers[name] = {}
    attachment: Any = ABSENT
    for unit, value in merged:
        if value is ABSENT:
            continue
        where = unit.where
        if where[0] == "record":
            record[where[1]] = value
        elif where[0] in ("policy", "scope", "payload"):
            containers.setdefault(where[0], {})[where[1]] = value
        elif where[0] == "scope-group":
            containers.setdefault("scope", {}).update(value)
        elif where[0] == "payload-group":
            containers.setdefault("payload", {}).update(value)
        elif where[0] == "file":
            if "attachment_id" in value:
                containers.setdefault("payload", {})["attachment_id"] = value["attachment_id"]
            if "attachment" in value:
                attachment = value["attachment"]
    for name, container in containers.items():
        record[name] = container
    fields = record.get("payload", {}).get("fields") if isinstance(record.get("payload"), dict) else None
    schema = 2 if ns == "item" and kind != "note" and isinstance(fields, list) and fields else 1
    wrapper: dict[str, Any] = {"ns": ns, "schema": schema, "updated_at": rank_value(record.get("updated_at", 0)),
                               "record": record}
    if attachment is not ABSENT:
        wrapper["attachment"] = attachment
    return FieldMerge(wrapper, ctx.clash)


def _stripped(wrapper: dict[str, Any]) -> dict[str, Any]:
    record = wrapper.get("record")
    out = {k: v for k, v in wrapper.items() if k != "updated_at"}
    if isinstance(record, dict):
        out["record"] = {k: v for k, v in record.items() if k not in ("updated_at", "created_at")}
    return out


def metadata_merge(local: Any, remote: Any, winner: Any) -> dict[str, Any] | None:
    """F4.7: two versions that differ only in timestamps; the winner's wrapper with the earlier created_at.

    None when anything else differs.  *winner* is the rank winner's wrapper (*local* or *remote*).
    """
    if not (isinstance(local, dict) and isinstance(remote, dict) and isinstance(winner, dict)):
        return None
    try:
        if _canon(_stripped(local)) != _canon(_stripped(remote)):
            return None
    except (TypeError, ValueError, RecursionError):
        return None
    out = dict(winner)
    l_rec, r_rec = local.get("record"), remote.get("record")
    if isinstance(l_rec, dict) and isinstance(r_rec, dict) and isinstance(out.get("record"), dict):
        lv, rv = l_rec.get("created_at"), r_rec.get("created_at")
        if _is_int(lv) and _is_int(rv):
            out["record"] = {**out["record"], "created_at": min(lv, rv)}
    return out


__all__ = ["ABSENT", "HISTORY_ROWS_KEPT", "FieldMerge", "canonical_vv", "field_merge", "find_base", "meet",
           "metadata_merge", "rank_value"]
