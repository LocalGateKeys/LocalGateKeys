# Items waiting for Pro: shared vectors

`gate.json` is written by `scripts/make_locked_items_vectors.py` from `src/localvault/locked_items.py` (contract
`docs/superpowers/specs/2026-12-01-free-import-locked-items.md`, L1, L2 and L5). Do not edit it by hand: change the
rules and the generator, run it, and commit both. The file is ASCII (non-ASCII ids are `\uXXXX` escapes), LF, keys
sorted, trailing newline. Python, Kotlin (`lgk-core`) and Swift (`AppSharedTests`) each read it and must agree.

Ids are opaque strings compared exactly (no case folding, no trimming). `live`, `locked`, `trash` and `known` are
arrays of ids; `live` never holds the same id twice.

## Top level

| Key | Meaning |
|---|---|
| `free_limit` | Assert it equals the platform's free item constant (Windows `licensing.FREE_ITEM_LIMIT`). Every case is built from it. |
| `schema`, `max_id_length`, `max_ids` | 1, 128, 40000: the list format's constants. |
| `comment` | Ignore. |

## `parse[]`: reading the stored list

`{name, raw, ids}`. `raw` is the decoded JSON value as stored (`null` = missing); `ids` is what the reader returns.
Accepted is exactly an object with the two keys `schema` and `ids` and no others, `schema` the JSON integer 1, and
`ids` an array of at most `max_ids` entries (counted before duplicates collapse) where every entry is a string of
1..`max_id_length` **Unicode code points** (Kotlin: `codePointCount`, Swift: `unicodeScalars.count`; not UTF-16
units, not grapheme clusters). Duplicates collapse, the first position is kept. Anything else reads as `[]` (fail
open), including `schema` `true`, `1.0` or `"1"`, a string holding JSON text, and one bad id anywhere in the list.
Never throw. Your JSON decoder must keep `1.0` and `true` apart from the integer 1 (for example check the token or
`NSNumber`'s type before casting).

## `parse_sized[]`: lists too big to write out

`{name, count, last_repeats_first, ids_count, first, last}`. Build `count` ids `"id-0"`, `"id-1"`, ...,
`"id-<count-1>"`; when `last_repeats_first` is true, replace the last one with `"id-0"`. Parse
`{"schema": 1, "ids": <those>}`: the result has `ids_count` ids, starting with `first` and ending with `last` (both
`null` when empty).

## `dump[]`: writing the list

`{name, ids, error, raw}`. Writing `ids` gives `raw` (`{"schema": 1, "ids": [...]}`, duplicates collapsed, order
kept), or, when `error` is true, the writer refuses (an empty or over-long id; also more than `max_ids` distinct
ids). Parsing `raw` gives `raw.ids` back.

## `prune[]`

`{name, locked, known, expect}`: drop list ids that are not in `known` (live ids plus Recently deleted ids); order
kept, duplicates collapsed.

## `cases[]`: the four rules on one vault

`{name, is_pro, offset, live, locked, usable, may_add, may_use, may_unlock, may_restore}` with
`usable = |live \ locked| + offset`:

- `may_add`: `{"<n>": bool}` = `mayAdd(n)` = `is_pro || usable + n <= free_limit`.
- `may_use`: `{"<id>": bool}` = `is_pro || id not in locked` (any id, live or not).
- `may_unlock`: `{"<id>": bool}` = `!is_pro && id in locked && id in live && usable < free_limit`; when true, "Use
  this item" removes the id from the list, when false the list is unchanged.
- `may_restore`: `{"<id>": bool}` for ids in Recently deleted (never in `live`): `id in locked || mayAdd(1)`.

`offset` is the Windows count of live items in the user's other vaults; phones pass 0 and must still pass these
cases with the given offset (it is just a number added to the count).

## `unlock_sequence`

`{is_pro, live, locked, steps[]}`; each step `{unlock, ok, locked_after, usable_after}` applies "Use this item" to
the list left by the previous step (`live` never changes).

## `arrivals[]`: import and restore planning

`{name, is_pro, usable, costs, expect}`. `placeArrivals(costs, usable, is_pro)`: walk the rows in order with
`remaining = is_pro ? infinity : max(0, free_limit - usable)`; a row with `cost <= remaining` is `"usable"` and takes
its cost, otherwise the whole row is `"locked"`. Greedy: later cheaper rows still fit. A cost-0 row (update, replace,
merge onto an existing item) always fits and adds no id: its target keeps its state.

## `sequences[]`: lifecycle

`{name, start: {is_pro, offset, live, trash, locked}, steps[]}`. Apply each step to the state left by the previous
one and compare `expect` (`locked_after`, `usable_after`, plus `ok`, `placements` and `may_use` where given; `may_use`
in a step lists ids, in `expect` it maps them to `mayUse` after the step). Ops:

| `op` | Effect |
|---|---|
| `import` | `rows[]`, each `{new: [ids the row creates], target?}`; cost = `len(new)`. `placements = placeArrivals(costs, usable, is_pro)`. Ids of `"locked"` rows are appended to the list (no duplicates), then every `new` id is appended to `live`. `target` (cost-0 rows) is informational. |
| `add` | `ok = mayAdd(1)`; if ok, append `id` to `live`. |
| `delete` | Move `id` from `live` to `trash`; the list is unchanged. |
| `restore` | `ok = mayRestore(id)`; if ok, move `id` from `trash` to `live` (a waiting item comes back waiting). |
| `purge` | Remove `id` from `trash`, then prune the list to `live` plus `trash`. |
| `unlock` | "Use this item": `ok = mayUnlock(id)`; if ok, remove `id` from the list. |
| `undo_import` | Remove `ids` from `live`, `trash` and the list. |
| `pro_seen` | `is_pro = true` and the list is cleared for good. |
| `pro_lost` | `is_pro = false`; the list stays as it is (empty after `pro_seen`), so nothing locks again. |
