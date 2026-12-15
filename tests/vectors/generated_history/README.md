# Recently generated passwords: shared vectors

Rules: `docs/superpowers/specs/2026-12-01-generated-password-history.md`, sections G1, G2 and G11. Read by the
Python, Kotlin and Swift tests; all three must give exactly these results.

## Entry

`{"id": str, "value": str, "created_at": int, "origin"?: str, "label"?: str}`, no other key. `id` is 16 lowercase
hex characters; `value` is 1..4096 UTF-16 code units with no NUL; `created_at` is an integer 0..2^53-1. An entry
that breaks any of this (wrong or extra keys, wrong types, bad id, value out of range) is dropped silently.

## prune.json

`{"version": 1, "spec": str, "cases": [case]}`, each case:

| Field | Meaning |
|---|---|
| `name` | case name (unique) |
| `note` | optional explanation |
| `now` | Unix seconds |
| `entries` | the stored list as read (may hold malformed rows, including non-objects) |
| `saved_passwords` | the current password of every saved, not-deleted login in the vault |
| `expected_ids` | ids of the list after pruning, in list order (newest first, ties by id ascending) |

Pruning, in order: drop malformed rows; drop `created_at < now - 2592000`; drop `created_at > now + 86400`; drop
values equal to a saved password after NFC normalisation of both sides (no trimming, no case folding); keep the
first entry for each value (exact string, after sorting newest first, ties by `id` ascending); keep 20.

## add.json

`{"version": 1, "spec": str, "cases": [case], "origins": [{"input": str, "expected": str | null}]}`.

Each case: `now`, `entries`, `saved_passwords` as above, `add: {id, value, origin_input, label_input}` and
`expected`, the whole resulting list as entry objects (absent `origin`/`label` keys are left out).

Adding: the new entry gets `created_at = now`; `origin` is the canonical origin of `origin_input` (null when unknown,
not http(s), plain http on a non-loopback host, or invalid); `label` is `label_input` trimmed and cut to 200
characters, left out when empty and always left out when an origin is known. An invalid value adds nothing. The new
entry is appended and the list pruned as above (so a value a saved login already has is not kept, and taking the same
value again moves it to the top under the new id).

`origins`: the canonical-origin function alone. Windows: `canonical_origin_for(origin_of(input))`; Swift:
`Origin.canonicalize(Origin.originOf(input))`; any error gives null.
