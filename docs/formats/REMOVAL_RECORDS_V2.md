# Removal records v2

Status: format frozen with the vectors in `tests/vectors/sync/removal/records.json` (2026-11-26, "Remove a
device without a new sync password", `docs/superpowers/specs/2026-11-26-remove-device-without-password-design.md`
sections B to D). Merge rules, quotas, the rotation note and the folder rules revised by the fix wave of
2026-11-26 (vectors `removal/records.json` and `removal/rotation_notes.json`).
Reference code: `src/localvault/sync/removal_records.py`, `src/localvault/sync/rotation_note.py`. Generator:
`scripts/make_sync_vectors.py` (`removal_records_file`, `rotation_notes_file`); checks:
`tests/test_removal_records.py`, `tests/test_sync_vectors.py`. lgk-core (Kotlin) and LGKCore (Swift) must
pass the same vectors.

A removal record says "device X was removed from this group", signed by the device that removed it. Every
removal (plain or lost) writes one, and it reaches every device of the group: through the folder and over
Wi-Fi (the `removals` and `key-update` messages, `LAN_SYNC_V3.md` section 7), so a Wi-Fi-only device learns
it from any peer and passes it on. A device that accepts a record drops the removed device from its Wi-Fi
peers and stops syncing with it.

A record is NOT a removal notice (`src/localvault/sync/removal.py`, `removed/<id>.lgkremoved`, format 1):
it never leads to an erase, and it has no epoch replay guard. A removed device id never comes back (a
removed device that pairs or joins again does so under a new id), so a record is permanent and replaying a
genuine one changes nothing. A lost removal writes both: today's notice (which may erase) and a record.

## 1. Format

Canonical JSON (keys sorted, `,` and `:` separators, no whitespace, no trailing newline; every value is
ASCII, so the UTF-8 and ASCII dialects give the same bytes), at most 4096 bytes:

```
{"device_id":…,"epoch":…,"format":2,"group_id":…,"issued_at":…,"kind":"drop"|"lost","signer":…,"sig":…}
```

| Field | Rule |
| --- | --- |
| `format` | the integer 2 (`true`, `2.0` refused) |
| `kind` | `drop`: a plain removal at `epoch`, the current epoch, no key change. `lost`: a removal that came with the rotation to `epoch`. |
| `group_id`, `device_id`, `signer` | ids (`[A-Za-z0-9._:-]{1,128}`, `engine.is_valid_id`); `signer != device_id` |
| `epoch` | integer 1..2^53-1 |
| `issued_at` | integer 0..2^53-1, Unix seconds; never checked against a clock and never used by the merge |
| `sig` | standard padded base64 of the 64-byte Ed25519 signature (strict: re-encodes to the same text) |

Signed message: `"localgatekeys|sync|removal-record|v2|"` ‖ canonical JSON of the record without `sig`.
The signing key is the signer's view-signing key: `signing_public` of its keyring member entry, or the
Ed25519 key pinned at Wi-Fi pairing for a Wi-Fi-only device (which keys count: section 7, "Signers").

Unlike a notice, the bytes MUST be the canonical JSON of the parsed object (a trailing newline, spaces,
another key order or a `\uXXXX` escape is `malformed`): records are stored and relayed as received, so
each record has exactly one byte form.

Folder path: `LocalGateKeys Sync/removed/<device_id>.lgkrec` (suffix `.lgkrec`, next to the notices).
Older builds never list `removed/` or ignore names they do not know.

## 2. Verify (`verify_record(raw, group_id, signers)`)

`signers`: device id -> raw 32-byte Ed25519 public key of every device this device trusts to sign.
Checked in this order; the first failure is the result:

1. `malformed`: more than 4096 bytes; not UTF-8; not strict JSON (duplicate keys, NaN, trailing data);
   not an object with exactly the 8 fields; a field breaking the table above; not canonical bytes; `sig`
   not strict base64 of 64 bytes.
2. `wrong-group`: `group_id` is not this group.
3. `self-signed`: `signer == device_id`.
4. `unknown-signer`: `signer` has no 32-byte key in `signers`.
5. `bad-signature`: the Ed25519 signature does not verify.

`parse_record(raw)` is step 1 only. `make_record` refuses (`malformed`, or `self-signed`) whatever a
verifier would refuse at steps 1 and 3.

## 3. Merge (`merge(known, incoming, group_id, signers, note_removed)`)

The result does not depend on the order of `known` or `incoming` (file-name order, arrival order, which
peer answered first) nor on `issued_at` (the signer chooses it, so a backdated record gains nothing).
Accepted records are permanent: once a device has accepted a record it never drops it, whatever happens
to its signer later.

1. Known. `known` holds the records this device accepted earlier. In their stored order, a record is kept
   when it parses (section 2 step 1), its `group_id` is this group, no kept record names the same
   `device_id`, and fewer than `MAX_RECORDS` are kept. Known records are NOT checked against `signers`
   and NOT refused for any signer reason. `K` = the device ids the kept known records name.
2. Verify. Every `incoming` record is verified (section 2, all steps); a failure is skipped silently. A
   verified record whose `device_id` is in `K` is a replay or a duplicate: skipped, not new. Equal bytes
   count once.
3. Refuse (one pass, not iterated):
   - a verified record whose `signer` is in `note_removed` (the `removed` ids of the bound rotation note
     this device holds, section 6; empty without one) is refused, before the mirror rule below: a bound
     note came with a key the removed device never got, so a lost device cannot take its remover out
     with it;
   - any other verified record R whose `signer` is in `K` is refused (a removed device cannot remove others),
     unless the kept known record naming R's signer is R's mirror image (it is signed by R's `device_id`):
     then R is live. So when B's record removing A was accepted first and A's record removing B arrives
     later (in either order), A's is kept too and the pair is a conflict: both devices are out on every
     device whatever the order the records arrived in, and A's real record is never shut out by B
     answering first;
   - "live" = the other verified records. A live record R is refused when at least one live record names
     R's signer (its `device_id` is R's `signer`) and not every such record is R's mirror image (it is
     signed by R's `device_id`). So when A removes B and B removes A, both arriving together, both are
     kept (mutual removal: both devices are out); when A removes B and B removes C, B's record is
     refused. A refused record still counts as live for this step, and a live record later put in
     `full` (step 4) can still refuse another.
4. Keep. The records not refused are the candidates, taken in ascending (`device_id`, `signer`, raw
   bytes) order (strings by code point, bytes lexicographically). A candidate whose `device_id` an
   earlier candidate already took is dropped (it is not new, not refused and not in `full`). Otherwise it
   is kept (new) when its signer has fewer than `MAX_PER_SIGNER` kept records (known ones count) and
   fewer than `MAX_RECORDS` records are kept; else it goes to `full`.
5. Report.
   - `kept`: the kept known records in their order, then the new ones in the order of step 4.
   - `new`: the new records.
   - `refused`: the refused records, sorted by (`device_id`, `signer`, raw bytes).
   - `full`: the records over a quota, in the order of step 4.
   - `conflicts`: the pairs (a, b), a < b, sorted, where the kept record for a is signed by b and the kept
     record for b is signed by a, and at least one of the two is new. Two known records that remove each
     other are no new conflict.

`merge_records(known, incoming, …)` = (`kept`, `new`) of `merge`.

Voiding (`void_by_note(known, group_id, note_removed, members)`), run on the known records before the
merge, only by the call that takes a new epoch's key together with its note (below): a known record of
this group is voided (dropped from `known`, reported `removal-voided`) when its `signer` is
in `note_removed`, its `device_id` is in `members` (the member ids of the key file of the note's epoch)
and its `device_id` is not in `note_removed`: the rotation kept that device in, and the note and the key
file are authoritative. It only un-removes the named device; the signer stays out (the note lists it,
and a record of the rotating device usually names it), every other known record stays, and the voided
record arriving again is refused by step 3. This is the one exception to "accepted records are
permanent". Without a key file of the note's epoch (a Wi-Fi-only group) nothing is voided. Only the
records this device had accepted before it took the key are voided ("older than the note"): a record's
`epoch` and `issued_at` are chosen by its signer, so neither is compared (a forward-dated record would
otherwise escape or a back-dated one be voided later); from that moment the bound note refuses the
listed signers' records (step 3), so none can be added afterwards. So after a lost removal (a rotation),
a record the lost device sent before it never takes the rotating device or any device the new key file
keeps out, and one sent after it is refused; after a plain removal (no rotation, no note) the mirror
rule above still applies until the next rotation.

Applying a merge to the state (`removal_records.apply`): `known` = the state's `removals`; `signers` = the
trusted signers plus the pinned keys of removed devices (section 7: their records are seen, so step 3
refuses them, instead of being skipped as `unknown-signer`); `note_removed` = the `removed` ids of the
note the caller passes when it takes a new epoch's key together with it (its own rotation; the folder
run that adopts a newer key file, section 7; a Wi-Fi `key-update`, `LAN_SYNC_V3.md` section 7), with
`members` = the member ids of that epoch's key file, when the note has authority (section 6, with
`incoming` as the same-run records; `Applied.bound` tells the caller); otherwise the held note only when it
is bound
(`bound_note`: `note_bound` is set and it verifies under the state's group, epoch and key), with no
`members` (no voiding), and only while no record of `incoming` that verifies against the trusted signers
(without the ids the note lists that are not members of the note epoch's key file) names the note's
signer (`names_signer`, section 6: otherwise the binding ends for good and the merge runs without the
note). A note whose `removed` contains this device is ignored (a genuine note never
lists a device that holds its key). Voiding comes first; a voided device's `lan_peers` entry is
un-revoked unless a kept record still names it. Each new record naming another device
revokes its `lan_peers` entry (without `lan_removed`) and drops the id from `members`, `unacked_members`,
`rekey_peers`, `collection_peers`, `heir_peers`, `attachment_peers` and `witness_peers`. A new record
naming this device is kept; the caller reports `removed-by-device` (never an erase). Issues (kind, detail;
the detail of each is English and is not translated):

| Kind | Detail | When |
| --- | --- | --- |
| `removal-conflict` | `<a>: <b>` | each pair in `conflicts` |
| `removal-records-full` | `<signer>: <device_id>` | each record in `full` |
| `removal-refused` | `<signer>` | each refused record that names this device |
| `removal-refused-member` | `<signer>` | once per signer whose refused records name another current member (a `members` id or an unrevoked `lan_peers` entry, not removed, not this device) |
| `removal-refused-note` | `<signer>` | once per signer, instead of the two rows above, when the signer is refused only because the note lists it (no kept record names it): a key change left it out, it is no removed device (re-review R5-M2) |
| `removal-voided` | `<signer>: <device_id>` | each known record voided by a note (once, when it is voided) |
| `removal-note-dropped` | `<note signer>` | once: the bound note lost its authority (section 6) |

All but `removal-voided` and `removal-note-dropped` are reported on every run while the condition holds (the
records arrive again).

## 4. Constants

`RECORD_FORMAT = 2`, `RECORD_LABEL = "localgatekeys|sync|removal-record|v2|"`, `RECORD_SUFFIX = ".lgkrec"`,
`MAX_RECORD_BYTES = 4096`, `MAX_RECORDS = 512` (kept per group: stored, sent over Wi-Fi),
`MAX_PER_SIGNER = 64` (kept per signer), `MAX_RECORD_SIGNERS = 128` (pins, section 7),
`FEATURE = "removal-v2"` (the `features` entry of a build that reads records and the Wi-Fi key handover).
Folder: `MAX_RECORD_FILES = 1024` (`.lgkrec` files read per run), `CLOUD_LAG_GRACE_SECONDS = 86400`.
Rotation note: section 6.

## 5. Plain removal of a keyring member (`keyring.drop_members`)

A plain removal rewrites the key file at the SAME epoch: the removed members' entries and device wraps
are dropped, every other field (KDF, salt, password wrap, `prev_mac`, the other members) is kept as is,
and `mac` is recomputed under the current group key, as a join does. Refusals (`KeyringError` reason):
`stale-trust` (the key file's epoch is not the trusted one), `tampered` (its `mac` does not verify under
the trusted key), `cannot-remove-self`, `not-member` (a device to remove is not listed), `share-group` (a
share group's owner signature covers the members: shares remove members by rotating). Vector:
`tests/vectors/sync/keyring_drop.json`.

## 6. Rotation note

A rotation note says which devices were removed when the group key changed to epoch N. A device hands the
new key over Wi-Fi (`LAN_SYNC_V3.md` section 7) only with a verified note, and never to a device the note
names, so a peer that the rotating device removed (for example a Wi-Fi-only device in no keyring, or one
whose record has not arrived yet) cannot get the key from a third device. Older builds never read it.

Canonical JSON (as section 1), format 2 (the unsigned format 1 never shipped; a reader refuses it), at most
`MAX_NOTE_BYTES = 139264` (136 KiB: `MAX_NOTE_REMOVED` ids of 128 characters, 1024 * 131 bytes, plus the
other fields, a 128-character `signer` and the signature included, under 500 bytes):

```
{"epoch":N,"format":2,"group_id":…,"mac":…,"removed":[…],"sig":…,"signer":…}
```

| Field | Rule |
| --- | --- |
| `format` | the integer 2 |
| `group_id` | an id (as section 1) |
| `epoch` | integer 1..2^53-1: the epoch of the new key |
| `removed` | ids, sorted ascending (code point), no duplicates, at most `MAX_NOTE_REMOVED = 1024`, never `signer` |
| `signer` | the id of the rotating device |
| `mac` | standard padded base64 (strict) of the 32-byte HMAC-SHA256 below |
| `sig` | standard padded base64 (strict) of the 64-byte Ed25519 signature below |

Body: the note without `mac` and `sig`. MAC: `mac_key` = HKDF-SHA256(IKM = G(N), salt = `group_id` UTF-8,
info = `"localgatekeys|sync|rotation-note|v1|"` ‖ decimal ASCII of N, length 32); `mac` =
HMAC-SHA256(`mac_key`, canonical JSON of the body). Only a device that holds G(N) can make or check the MAC.
Signature (security re-review R4-I1): `sig` = Ed25519 by the signer's record-signing key (the key its
removal records are signed with, section 2) over `"localgatekeys|sync|rotation-note|v2|"` ‖ canonical JSON
of the body. A key change itself is not signed (any holder of G(N-1) can make one), so the signature is
what says who made the rotation; the key file format does not change.

`make_note(G(N), removed, signer identity)`: sorts and de-duplicates `removed`; an invalid id or a list
naming the signer is `malformed` (checked first), more than 1024 ids is `too-many`. `verify_note(raw,
G(N))`, in this order, the first failure is the result (the signature is not checked here, see
`signed_by` below):

1. `malformed`: more than 136 KiB; not UTF-8; not strict JSON; not an object with exactly the 7 fields; a
   field breaking the table (also more than 1024 ids, unsorted or duplicate ids, the signer listed); not
   canonical bytes; `mac` not strict base64 of 32 bytes; `sig` not strict base64 of 64 bytes.
2. `wrong-group`: `group_id` is not G's group.
3. `wrong-epoch`: `epoch` is not G's epoch.
4. `bad-mac`: the MAC does not match (constant-time compare).

`signed_by(note, key)`: true when `sig` verifies under the raw 32-byte Ed25519 `key` the caller trusts for
`signer`.

File: `removed/epoch-<N>.lgkrot` (`note_name(N)`, decimal N). Kept in the state as `rotation_note` (the
raw bytes; one note, for the current epoch) with `note_bound` (state JSON key `note_bound`, written only
when true).

Binding (security re-review R3-C1). Every holder of G(N) can make a note of epoch N, including a device
removed without a key change (it keeps G(N)) and, at an epoch no rotation of this build made, any member.
So a note has a say over records (refusing, section 3 step 3; voiding) only when this device got it
together with G(N): its own rotation (`note_bound` true), the folder run that moved it from an older
epoch to N (a note of N in the folder in that same run), a folder added with a fresh key, or an accepted
Wi-Fi `key-update` (whose note is checked before the key is taken). A note found later at the epoch the
device already holds is kept unbound: it only gates the Wi-Fi handover (`LAN_SYNC_V3.md` section 7) and
refuses or voids nothing. A note whose `removed` contains this device is ignored and not kept.

Authority (security re-review R4-I1, `note_authority`). Any holder of G(N-1) can also mint the key change
to N itself and write its note, so a note taken with its key binds only when, at that moment:

- its `signer` is a trusted record signer here (`trusted_signers`, section 7: this device itself, a member
  of the accepted key file whose signing key equals its pin and that the user confirmed, an unrevoked
  Wi-Fi peer), and `sig` verifies under that key;
- no record this device holds names the signer (`trusted_signers` leaves removed devices out), nor does a
  record verified against the trusted signers that arrives in the same run or message (which came first
  is unknown, so the note gets no say: fail closed);
- the note lists neither this device nor its signer;
- with a key file of epoch N (a folder adoption, a Wi-Fi `key-update` with `keyring`), the note lists no
  member of it (security re-review R6-M1, rule 2): a genuine rotation never lists a device it keeps, so a
  note that does is a forgery that keeps its target in to stay unnoticed. A Wi-Fi-only group has no key
  file to compare.

Otherwise the note is kept unbound: it still gates the Wi-Fi handover (handing the key on with it is safe:
its author already holds the key, and a note listing honest devices only keeps them from getting the key
over Wi-Fi; they get it from the folder or a later handover) but it refuses and voids nothing, and no
issue is reported for it. So a key change minted by a device removed without a new sync password (it
keeps the old key) never voids its own removal on a device that knew of it. And when a device had
accepted the lost device's record removing the rotating device before the rotation, the rotating device is
removed there, its note has no authority there, and the round 2 result stands: both are out (`removal-
conflict`) until the user joins or pairs the rotating device again.

Losing authority (security re-review R5-M1). A bound note loses its authority for good as soon as this
device sees a record that verifies against its trusted signers (section 7: pinned, confirmed, not removed
by a kept record) and names the note's signer, also one signed by a device the note lists:
`names_signer(incoming, signers, note signer)`, where `signers` are the trusted signers without the ids
the note lists that are not members of the stored key file of the note's epoch (`ring_members`; none in a
Wi-Fi-only group; security re-review R6-M1, rule 1: a lost Wi-Fi-only device whose removal record was
suppressed is still a trusted Wi-Fi peer, and must not end its remover's binding). Then `note_bound` is set to false (saved), the
note refuses nothing from then on (including in that same merge), and `removal-note-dropped` is reported
once. The note is kept and still gates the Wi-Fi handover. Nothing is cached about refused records: the
remover writes its records back (section 7) and sends them over Wi-Fi, so they are accepted when they
arrive again, under the usual merge rules (a mirror is a `removal-conflict`, both out). This covers a
device removed without a new sync password that deletes the record removing it before another device
reads it and then mints the key change: if its note lists its remover and its key file keeps the remover
in (to stay unnoticed), the note gets no authority at all (rule 2 above); a binding that another trusted
device ends is covered by this paragraph. A device that a kept record removes is no trusted signer, and
a listed device outside the note epoch's key file does not count, so the lost device of a genuine lost
rotation (a key-file member or Wi-Fi-only) cannot end the binding of its remover's note this way.
Remaining: a device removed without a new password that suppresses its removal, mints the key change
with its remover left out of the key file, and lists it in its note binds there; the remover's records are
refused for that epoch. That form is visible: the remover reports `removed-or-conflict`, the other
device `member-dropped` for the remover (the documented race of a removed device acting first).

Writer (a rotation to epoch N: a lost removal, a password change, a folder added with a fresh key):
`removed` = every id this device knows as removed (the ids its kept records name, its revoked `lan_peers`
entries) plus the devices this rotation removes, without this device and without every member of the new
key file (a folder member revoked only over Wi-Fi that the key change keeps, for example: listing one
would cost the note its authority, rule 2 above). These are at most `MAX_RECORDS`
(512) plus the `lan_peers` entries (at most 16) plus the key-file members (at most 16), well within
`MAX_NOTE_REMOVED`, so the bound never stops a rotation (a lost removal or a password change). A writer
still checks it and stops with `removal-records-full` before any write if it is ever exceeded (a state no
build writes). The note is written BEFORE the key file; a note that cannot
be written stops with `write-failed` and the key file is not touched. The rotating device keeps the note.

Folder readers (each run with a trusted key file of epoch N): the held note, if it verifies under G(N),
is kept, and written back (best effort) when the folder's note is missing or does not verify (a
concurrent rotation's note may have overwritten it); else the folder's note, if it verifies, is taken;
else the device holds no note and hands no key over Wi-Fi. A note listing this device is dropped. An
epoch change by the folder replaces the held note. In the run that changes the epoch, this note is bound
when it has authority (above, with the run's records as the same-run records), and it and the members of
the trusted key file of epoch N are used for the run's records (section 3:
voiding, then the merge with `note_removed`) before the records are applied, so a device adopting a lost
removal voids the lost device's records against devices the rotation kept in. In a later run at the same
epoch the held note keeps its binding (the same bytes) unless it lost its authority (above, decided on
that run's records first); a note taken from the folder then is unbound.

## 7. Folder rules

Reading records (`FolderSync.read_removal_records`): every name in `removed/` ending in `.lgkrec` is
listed and sorted. A file is read only when its name is `<valid device id>.lgkrec`, at most
`MAX_RECORD_FILES` (1024) of them in name order, at most 4096 bytes each, and it is passed on only when it
parses and its `device_id` equals the file name. Every other `.lgkrec` file counts as unreadable; any
unreadable file gives the notice `removal-records-unreadable` with detail `<n> file(s)`. Signatures are
checked by the merge (section 3). Garbage files never stop the run or other records from being read;
a file overwritten with garbage hides its record only until the signer writes it back (below), and a
device that already accepted a record keeps it.

Republishing (`_republish_own_records`, each run): for each kept record this device signed, its file is
written back unless it already holds exactly that record or holds a record for the same device by
another trusted, not removed signer (two devices that removed the same device do not overwrite each
other). A missing, deleted or overwritten (garbage, a removed device's record) file is restored.

Signers (`trusted_signers`): this device's own key; each unrevoked `lan_peers` entry's `signing_public`
(pinned at Wi-Fi pairing); and each member of the stored, accepted key file whose `signing_public` equals
its pin in `record_signers`, unless it is in `unacked_members`. A state that has not recorded its members
(`members_epoch` absent: from before member tracking) trusts no key-file member. An id that a kept record
names, a revoked `lan_peers` entry, or an id with two different keys from these sources is left out.

Pins (`record_signers`, device id -> base64 signing key, at most `MAX_RECORD_SIGNERS` = 128):
- the first key seen per member is pinned (from the stored key file at the start of each folder run, and
  from each newly accepted key file); a pin is never replaced by a newer key file, so anyone with the group
  key who rewrites a member's `signing_public` at the same epoch gains nothing;
- a member whose key-file key differs from its pin is added to `unacked_members` (it signs no record) and
  is reported `signer-changed`; when the user confirms it (**These are my devices**,
  `acknowledge_members`), its pin is set to the key-file key;
- pins of removed devices are kept: their records are verified with them and refused (section 3);
- when the map is full, pins of ids that are neither a key-file member nor a Wi-Fi peer are dropped first;
  a pin that still does not fit is not added (that member signs no record).

Plain removal by this device (`drop_folder_members`): records are written before the key file. A record
this device would not keep itself (its `MAX_PER_SIGNER` or `MAX_RECORDS` reached) stops the removal with
`removal-records-full` before any write. When the key file write is refused (`keyring-changed`) after the
records were written, the removal took effect (every device accepts the records): it is applied locally and
no error is raised. A lost removal (rotation) goes ahead over the quota, because the new key already cuts
the device off; the report then carries `removal-records-full` `<self>: <device_id>`.

Cloud lag: a device that took the epoch-N+1 key over Wi-Fi may see the folder's epoch-N key file before its
cloud client downloads the new one. When the folder's file is the direct predecessor of the held one (same
group, epoch N, opens with this device's wrap, the held file's `prev_mac` chains from its key), the run
writes nothing at all (no key file, view, record or note; the held file may have come from a device that
made it up and is never published from here) and reports nothing, for up to `CLOUD_LAG_GRACE_SECONDS`
(24 h) from the first such run (`cloud_lag_since`). After that the held file is restored with the usual
`keyring-restored` notice. Taking a new key resets `cloud_lag_since`.

## 8. Vectors

`tests/vectors/sync/removal/records.json` (README section "Removal v2"): `constants`; `writer` (A's `drop`
and `lost` of C, the signed message and the exact text); `verify` (valid cases and every code of section
2); `merge` (each case: `known_b64`, `incoming_b64`, `signers` -> `kept_b64`, `new_b64`, `refused_b64`,
`full_b64`, `conflicts`; first per device, two records for one device in both orders, replay, removed
signer, backdated retaliation (accepted as a conflict: it mirrors the known record), the mirror of a known
record, mutual removal, chains, mirror and third, known records, invalid records,
the per-signer quota and the total cap). A port must also get the same result with `incoming` reversed.

`tests/vectors/sync/removal/rotation_notes.json`: `constants`; `make` (G(2) of `expected.json`,
`removed_input` -> `mac_key_hex`, `body_text`, `note_text`); `verify` (valid and every code of section 6);
`make_refusals`.
