# LAN sync version 3: sealed hello and commit-then-reveal pairing

Status: format frozen with the vectors in `tests/vectors/sync/lan/v3/` (security scan 2026-11-12, findings
F-02 and F-03 of the LAN sync report).
Reference code: `src/localvault/sync/transport.py` (sealed hello, pin), `src/localvault/sync/pairing.py`
(offer version 2, reveal, code), `src/localvault/sync/lan_sync.py` and `state.py` (the pin in the vault).
Generator: `scripts/make_sync_vectors.py` (`lan_v3_session_files`, `lan_v3_enroll_files`); the Mac host
offer vectors come from `scripts/gen_mac_sync_vectors.py`. lgk-core (Kotlin) and LGKCore (Swift) must pass
the same vectors. Everything not named here is unchanged from protocol version 2 (`docs/SYNC.md`,
"Protocol changes in this version (2026-10-24)", and the `pairing.py` module docstring).

All byte strings below are ASCII. `‖` is concatenation. Base64 is standard with padding. "Canonical
JSON" is `json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))`. Every frame on
the socket is a 4-byte big-endian length followed by its payload.

## 1. Why

- **F-02.** In version 2 the first frame of every Wi-Fi connection is a clear-text signed hello with the
  group id, device id, signing key and exchange key. A device dials the saved addresses of its peers on
  any network, so a host on a foreign network that happens to own such an address learns a stable
  identifier and can track the device. Version 3 encrypts the hello to the responder's pinned exchange
  key, with a fresh key per connection: an outsider sees fixed-size random bytes.
- **F-03.** In version 2 the 6-digit verification code is a hash of values the new device chooses or
  knows from the QR. Someone who saw the QR could grind device ids or keys offline until its request
  shows the same code as the real device. Version 3 mixes in a 32-byte reveal that the inviting device
  commits to in the QR and sends only after the request is fixed.

## 2. Sealed hello (transport protocol version 3)

### 2.1 Inner hello

The inner hello is the version-2 session hello with `"version":3` and the signing label
`localgatekeys|sync|session-hello|v3|`. Same fields, the same counter, nonce and ephemeral X25519 key
rules; `SessionHello.to_bytes()` is its canonical JSON (at most 1022 bytes).

The session key is the version-2 recipe with `v3` in both labels: salt =
SHA-256(`localgatekeys|sync|session-salt|v3|` ‖ sorted hellos), info =
`localgatekeys|sync|session-key|v3|` ‖ session id, IKM = X25519(ephemeral, peer ephemeral) ‖
X25519(static, pinned peer static). Both hellos of one connection must have the same version. The
encrypted frames are unchanged: their metadata keeps `"version":2`.

### 2.2 Sealing

Notation: `S_R` = the responder's 32-byte static exchange public key, as pinned by the initiator for the
peer it means to reach (`require_trusted(peer_id)`); `x_i` / `X_i` = a fresh X25519 key pair for this one
connection (never reused, erased after the handshake).

```
es        = X25519(x_i, S_R)                     # all-zero result: refuse
k_role    = HKDF-SHA256(ikm = es, salt = X_i ‖ S_R,
                        info = "localgatekeys|sync|sealed-hello|v3|" ‖ role, length 32)
            # role = "initiator" or "responder"
aad       = "localgatekeys|sync|sealed-hello|v3|" ‖ X_i
plaintext = u16be(len(inner)) ‖ inner ‖ zero bytes        # exactly 1024 bytes
box       = AES-256-GCM(k_role, nonce = 12 zero bytes, plaintext, aad)   # 1040 bytes with the tag
```

Each key encrypts exactly one message (fresh `X_i` per connection), so the fixed nonce is safe.

- **Initiator first frame:** canonical JSON `{"box":b64(box_initiator),"eph":b64(X_i),"signature":"","version":3}`.
  `signature` is always the empty string: a released version-2 build parses this as a hello of another
  version and answers with its refusal `{"refused":"version","version":2}` instead of closing.
- **Responder answer:** canonical JSON `{"box":b64(box_responder),"version":3}` (same `es`, `aad`; key
  `k_responder`; the inner hello is the responder's version-3 hello for the same session id).

Both frames have a fixed length (the base64 of 1040 bytes plus the fixed JSON), whatever the device ids.

### 2.3 Responder rules, in order

1. A first frame that is an enrollment request is handled as before.
2. A clear-text hello of version 2 from a peer that is **not** pinned (2.5) is answered as in version 2
   (older initiators keep working). From a pinned peer: verify it fully first (signature, group,
   pinned keys, fresh counter); then answer only `{"refused":"version","version":3}` and close. A hello
   that does not verify is closed without an answer.
3. A hello of a version other than 2 or 3 gets `{"refused":"version","version":3}` (unchanged rule).
4. A version-3 first frame must have exactly the keys `box`, `eph`, `signature` (`""`), `version` (3),
   `eph` 32 bytes, `box` 1040 bytes. Compute `es` with the own static exchange key, open `box` with
   `k_initiator`, check the padding (length 1..1022, all padding bytes zero), parse the inner hello
   strictly as version 3, and verify it like a version-2 hello (pinned peer, signature, fresh counter).
   **Anything that fails closes the connection without any answer**, so a non-member, a wrong key or a
   replay learns nothing.
5. Answer with the sealed responder hello, derive the session key, open the first encrypted frame; only
   then count the address as verified and pin the peer (2.5).

### 2.4 Initiator rules

- Never send a clear-text hello. `request` needs the expected peer id (the key to seal to).
- An answer `{"refused":"version","version":N}` means the peer speaks version N: report "peer needs an
  update" (N < 3) or "this device needs an update" (N > 3). Do not retry in clear text.
- Otherwise the answer must be the sealed responder frame (exact keys, 1040-byte box) that opens with
  `k_responder`; its inner hello must be the expected peer's, for the same session id. Pin the peer once
  the encrypted response opens.

### 2.5 The pin (downgrade protection)

A device pins a peer to version 3 the first time a sealed session with it succeeds, in either role, and
when it pairs through a version-2 offer (both sides, at enrollment). The pin is kept in memory
(`SyncState.sealed_peers`) and in the encrypted vault, as the integer field `"hello":3` of the peer's
`lan_peers` entry (absent = not pinned; a reader keeps unknown entry fields). A pin is never removed
except with the peer itself (removal, pairing again). Once pinned, a clear-text hello claiming to be that
peer is refused (2.3, step 2), so an attacker cannot push two updated devices back to the clear hello.

### 2.6 What is left (documented, accepted)

- **Addresses.** A device still dials the saved address of a paired peer on any network (a phone has no
  discovery of its own and a PC may not see the peer's announcement). The sealed frame reveals no
  identifier, but the destination address and port, the timing and the fixed frame size are visible and
  can be linked to the same saved address.
- **Responder confirmation.** A captured sealed first frame that the intended responder never saw (or
  that is replayed after the responder restarted, when its counters start again) gets a sealed answer
  from that responder and silence from anyone else. This tells the replayer only that the host owns the
  key the frame was sealed to; the answer is still encrypted to `es`.
- **Responder secrecy.** The responder's sealed hello is protected by `es`, which a later leak of the
  responder's static exchange key would open (the inner hello holds only public values). The session key
  keeps forward secrecy from the ephemeral exchange.
- **Version probe.** A hello of another version still gets the plain refusal, which shows that the host
  runs LocalGateKeys (version 3), not which device it is.

## 3. Commit-then-reveal pairing (offer version 2, enrollment version 3)

### 3.1 Offer

The inviting device creates a version-2 offer (`OFFER_COMMIT_VERSION`). Random reads, in order: offer id
(uuid4, 16 bytes), transcript nonce (32), pairing secret (32), code (4 bytes at a time, as before), then
the **reveal** (32). The bundle (and so the QR and `public_dict`) gets one more field:

```
"commit": b64(SHA-256("localgatekeys|sync|enroll-commit|v3|" ‖ reveal))      # and "version": 2
```

The reveal itself is never in the bundle, the QR or a log. A version-2 bundle without a 32-byte `commit`
is malformed. A reader ignores a `commit` in a version-1 bundle (the old flow runs); the inviter of a
version-2 offer refuses the old body (3.2), so stripping the version from a QR gains nothing.

### 3.2 Request

For a version-2 offer the enrollment transcript and the request body have `"version":3`; everything else
(fields, encryption, MAC, signature) is as for version 2. For a version-1 offer they keep version 2.
The inviter refuses a body older than the offer takes (version 1, or version 2 for a version-2 offer) with
`update-needed`, before any other check, and sends no reveal.

### 3.3 Reveal frame

Only after a request has decrypted and verified (MAC and signature) and so consumed the offer, the
inviting device sends, on the same connection and before the reply or refusal:

```
"LGKENROLLRV1\n" ‖ canonical JSON {"reveal": b64(reveal)}
```

It is sent at most once per offer: a failed request, a request after the offer was used up and an old
body get no reveal. If the reveal cannot be sent (the connection dropped), the pending request is
declined. The new device checks SHA-256(label ‖ reveal) against `commit` (a mismatch, a second reveal or
a malformed frame aborts), and then reads the usual reply (`LGKENROLLOK1\n` or `LGKENROLLNO1\n`).

### 3.4 Code

```
code = u32be(SHA-256("localgatekeys|sync|enroll-verify|v3|" ‖ transcript ‖ reveal)[0:4]) mod 10^6
```

as 6 ASCII digits. The inviting device shows it with Accept / Decline (it knows the reveal); the new
device shows it only after the reveal checked out. A new device that pairs through a version-2 offer
refuses a reply that came without a matching reveal.

Why this stops grinding: the request (device id, keys, endpoint, name) is fixed and encrypted before the
reveal exists anywhere but the inviting device, and only that one request ever receives it. The holder of
the QR has one try at a 1-in-10^6 code match, and the user compares the codes.

### 3.5 Compatibility

| Inviter | New device | Result |
| --- | --- | --- |
| this version (offer v2) | this version | commit-then-reveal, code v3, both pin the sealed hello |
| this version (offer v2) | released build | the old build sends a version-2 body: `update-needed`, nothing is added |
| released build (offer v1) | this version | version-2 body, code v2 as before, no pin yet (the first sealed sync pins) |

Released parsers ignore unknown bundle keys, so they read the version-2 QR and get the clear
`update-needed` answer.

## 4. Vectors

`tests/vectors/sync/lan/v3/` (README section "LAN protocol version 3"):

- `session.json`: two connections (A initiates, B initiates) with the inner hellos, every sealing value
  (`es`, salt, info, both keys, aad, padded-plaintext hashes, both frames), the session key and one
  request and response; the version-3 refusal. `sealed_hello_initiator.bin`, `sealed_hello_responder.bin`,
  `frame_initiator.bin`, `frame_responder.bin` are the first connection, with the length prefix.
- `qr_payload.txt`, `enroll_request.bin`, `enroll_reveal.bin`, `enroll_reply.bin`, `enroll.json`: one
  commit-then-reveal enrollment of B by A (reveal, commit, transcript, body, reveal frame, code, reply).
- `names.json`: the `name` message of section 5 (texts with their verdict, and the stored-name scenarios: an
  old pairing without a name, a rename, a name for another device id, an older peer).
- `tests/vectors/sync/mac/host_offer.json`: offers made by `create_pairing_offer` with the five random
  reads of 3.1 (`random_reads_hex`).
- `tests/vectors/sync/lan/session.json` keeps the version-2 connections; its `version_refusal` is what a
  released version-2 responder sends.

Checks a port must make: seal both hellos from the listed private values and compare byte for byte; open
them in both roles; refuse the first connection's frame with the keys of A and C; derive the session key;
open the request and response frames; check the reveal against the commitment, compute the code, open the
reply with the reveal and refuse it without.

## 5. Device names (2026-11-21)

A device that joined by scanning a pairing code used to show its host as "Device 26bb8b7d": the request
carries the new device's name, the reply does not carry the inviter's. Since this version every Wi-Fi sync
carries both names, inside the authenticated, encrypted session (one more request/response message, like
`features` and `heir-hello`):

```
{"type":"name","device_id": <the sender's own device id>,"name": <its name>}
```

- The initiator sends it after the view exchange, on every exchange (so a rename arrives on the next sync).
  `name` follows `check_device_name` (1..64 UTF-8 bytes, no character below U+0020, no U+007F); anything
  else, a missing or extra field, or a `device_id` that is not 1..64 bytes, is `bad-message`.
- The responder stores the name on the `lan_peers` entry of the **authenticated** peer only when
  `device_id` is that peer's id (a name claimed for another id is ignored, and the reply is sent anyway),
  then answers with its own `{"type":"name","device_id","name"}`. The initiator stores the answer the same
  way, only when its `device_id` is the peer it dialled. A phone keeps its paired host's name next to the
  pinned peer (Keychain / Android paired-peer slot, field `name`), since the host is not in its `lan_peers`.
- A device in licence-only mode, or without a name to give, answers `bad-message`.
- Display only: a name is never used to identify a device; the pinned keys do.

Compatibility: every released build parses messages strictly and answers an unknown `type` with
`bad-message` inside the session, which the initiator ignores (the stored name, or none, stays). So a new
build syncs with a released one exactly as before, in both directions, and the name appears once both are
updated, for devices paired before this change too, without pairing again.

Why enrollment is unchanged: the agreed design was for the new device to announce, in its request, that it
reads an inviter name. Every released inviter (desktop `_verify_enrollment_body`, `Enrollment.swift`,
`Enrollment.kt`) refuses a request body with any field outside its exact set, and a body `version` above the
one it expects, before the MAC and signature are checked; the transcript the MAC and signature cover is
rebuilt from those same fields, and the outer frame is parsed with an exact field set too. So no marker
covered by the MAC and signature exists that a released inviter accepts. The first sync after pairing (the
app syncs right away) carries the name instead, under the session's authentication, with no change to the
pairing messages or vectors.

Names sent: the Mac and the Windows desktop send the computer's own name (Windows: `COMPUTERNAME`, else the
host name without a `.local`-style suffix), with control characters removed and cut to 64 UTF-8 bytes; "Windows
PC" only when no usable name exists. This applies at pairing (the request's `name`) and in the `name` message. The
phones send their model name as before. Windows (2026-11-27), like the iPhone and iPad, has a "Device name"
setting (Settings and the Sync screen; 1..64 UTF-8 bytes, no control characters, empty = not set): when set it is
sent instead of the computer's name, used for new setups, and sealed into this device's own `name_ct` in the
cloud-folder key file before the next folder run (same epoch, MAC recomputed, nothing else changes). A nickname
the user gives another device (its row's Rename) is kept in this device's encrypted vault only and wins over the
name that device sends; it is never sent in a `name` message, never synced and never written to the folder.

## 6. One exchange at a time per pair of devices (2026-11-21)

Two exchanges in opposite directions at once (A syncs with B while B syncs with A) let a view built before a
save arrive after a newer generation of the same device was already seen, which the rollback witness reads as
"now using an older copy of its vault". Rollback detection stays as strict; instead, per pair of devices:

- While a device's own exchange with peer X is in flight, it answers every request from X with
  `{"type":"error","reason":"busy"}` (before any other check of the request's content).
- While it serves X (a request from X within the last 10 seconds) it starts no exchange of its own with X; the
  run is skipped without an issue and the next scheduled run goes ahead.
- A new initiator that gets `busy` ends its run quietly (no issue, nothing written).
- A released build that gets `busy` reports "The other device refused to sync" (`peer-refused`) for that run;
  the next run normally succeeds. `busy` is not in the `error` reasons the vectors pin.

Desktop `lan_sync.PeerExchanges`, `LanExchanges` in LGKCore and lgk-core.

## 7. Removal v2 (2026-11-26)

Remove a device without a new sync password (`docs/superpowers/specs/2026-11-26-remove-device-without-password-design.md`):
removal records (`docs/formats/REMOVAL_RECORDS_V2.md`) travel over Wi-Fi, and a device that holds a newer
group key hands it to a paired peer exactly one epoch behind, so Wi-Fi-only devices follow a key change
without pairing again. Revised by the fix wave of 2026-11-26 (`removal-v2` was not shipped before it, so
these messages changed without a version bump): the rotation note in `key-update`, up to 512 records,
`removals` before the view, and `key-mismatch`. Three more request/response messages inside the
authenticated, encrypted session:

```
{"type":"removals","records":[<record>, ...]}
{"type":"key-update","group_id":…,"epoch":…,"key":…,"keyring":…|null,"records":[<record>, ...],"note":…}
{"type":"key-ok","epoch":…}
```

- `records`: 0..512 (`MAX_RECORDS`) entries, each the standard padded base64 (strict) of a record's raw
  bytes, 1..4096 bytes. The message parser checks only this shape; the receiver merges the entries
  (`REMOVAL_RECORDS_V2.md` section 3, always as incoming: verified, never taken as known).
- `key-update`: `group_id` an id; `epoch` an integer >= 1 (the new epoch); `key` base64 of the 32-byte
  new group key `G`; `keyring` base64 of the key-file bytes at that epoch (at most 256 KiB), or `null` when
  the sender has none (a Wi-Fi-only group); `note` (required) a non-empty standard padded base64 string
  (strict) of the rotation note of that epoch (`REMOVAL_RECORDS_V2.md` section 6), at most
  4 * ceil(139264 / 3) = 185688 characters (unchanged by the signed format 2 note: its 128-character
  `signer` and 64-byte signature fit in the same 136 KiB bound).
- `key-ok`: `epoch` an integer >= 1, the receiver's epoch after the update.
- Any other shape or an extra or missing field (`note` missing, `null`, empty or not strict base64) is
  `bad-message`.

A peer reads these only when its `features` list contains `removal-v2` (`FEATURES` is
`["collections","removal-v2","icons"]` since section 8); the peers that announced it are kept in `rekey_peers` (both sides record
the other's list from the `features` request and its answer). A `features` exchange is due with a peer not
in `collection_peers`, and once per run of the app with one in `collection_peers` but not in `rekey_peers`
(a peer that updated since; an older build is not asked on every exchange). To any other peer nothing
changes: `removals`, `key-update` and `key-ok` are never sent, and an older build answers an unknown
`type` with `bad-message`, which the sender ignores.

Order of one exchange (initiator; a licence-only PC sends none of these and answers them `bad-message`):

1. `features`, when due, as the FIRST request of the connection. It is sent once (no retry). Its reply
   `error` `busy` ends the run with no issue (as a `busy` view, section 6); the peer closing the
   connection before answering is `not-accepted`; another unreachable peer is reported as for the view.
   Its answer updates `collection_peers` and `rekey_peers` (sent to older builds too: the message is
   unchanged and they answer it on its own).
2. `removals`, with a peer in `rekey_peers` (after step 1's answer), on every exchange: the initiator
   sends its kept records, the responder merges them (a bound note can lose its authority here,
   `REMOVAL_RECORDS_V2.md` section 6; that is saved too) and answers `removals` with its own kept records,
   which the initiator merges. When it is the first request, it is handled as step 1 (once, `busy`,
   `not-accepted`). A kept record naming this device or the peer ends the run (below).
3. The initiator reloads its state and sends its `view`; then `blob-get`, `heir-hello`, `name`, `witness`
   as before. Neither `features` nor `removals` is sent after the view.

So records reach a peer even when the views cannot be exchanged (another key at the same epoch, below),
and the peer's features are known before a key handover.

Key handover (a peer in `rekey_peers` only):

- Responder ahead: a `view` whose `epoch == state.epoch - 1` gets a `key-update` reply (this device's
  group id, epoch, `G`, key file, records and note) instead of `error` `epoch-behind`
  (`lan_sync_serve.py`), when the sender rule allows it. The initiator checks it (receiver rule below),
  takes the key and ends the run; the next run syncs.
- Initiator ahead: when the reply to its `view` is `error` `peer-epoch-behind` (the error carries no
  epoch) and the epoch of the last `view` this device received from that peer was `state.epoch - 1`, the
  initiator sends `key-update`; the responder answers `key-ok` with its new epoch, and the run ends.
  "The last view received" is stored on the peer's `lan_peers` entry as `seen_epoch` (an integer, set from
  every `view` the peer sent or answered with, and from `key-ok`; a reader keeps unknown entry fields).
- Only exactly one epoch behind: any other gap, a peer not in `rekey_peers`, or a sender rule that forbids
  the handover keeps today's behaviour (`epoch-behind` / `peer-epoch-behind`, "older sync key", pair
  again).

Sender rule (`lan_sync_removal.key_update_message`): `key-update` goes only to a listed, unrevoked peer in
`rekey_peers` that no kept record names, exactly one epoch behind, and only when this device holds a
rotation note that verifies under its current group id, epoch and key (`held_note`) and whose `removed`
does not contain the peer. A rotation made by an older build writes no note, so it gives no handover
(those peers pair again, as before). `keyring` is the key file this device holds when its epoch is the
current one, else `null`; `records` are all kept records; `note` the held note.

Receiver rule (`lan_sync_removal.accept_key_update`, both roles), in order:

1. The sender is a listed, unrevoked peer that no kept record names; `group_id` is this group; `epoch` is
   exactly this device's epoch + 1 (never + 2, never the same).
2. Every record in the message is merged first (incoming, verified). A kept record naming this device:
   stop (below). The sender must not be named by any record in the message (verified or not) nor by any
   kept record, and must still be unrevoked.
3. `note` must verify under (this group, `epoch`, `key`) (`verify_note`, any code refuses), and its
   `removed` must contain neither this device nor the sender.
4. A device that holds a key file needs `keyring`: it must authenticate from the held key
   (`keyring.accept_keyring(keyring, trusted=(group_id, epoch, G), identity)`: chains from the held key
   by `prev_mac`, `mac` under the new key, this device's own wrap opens it) and give exactly `key` at
   `epoch`. A device without a key file (Wi-Fi-only) takes `key` as is and ignores `keyring`.
   The note binds (`note_bound`) only when it has authority (`REMOVAL_RECORDS_V2.md` section 6: signed
   by a trusted signer here that no record removes, the message's records included, which step 2 has
   merged, and listing no member of `keyring` when one is sent); otherwise the key is still taken and the
   note kept, unbound, for the handover.
   With the key file accepted and a note with authority, the known records it and the note override are voided
   (`REMOVAL_RECORDS_V2.md` section 3, `void_by_note` with the note's `removed` and the key file's
   members; only records this device had accepted before this message) before the members below are
   worked out, each reported `removal-voided` `<signer>: <device_id>`. A Wi-Fi-only device voids
   nothing.
5. Then the state gets the new `epoch` and `key` with the folder's epoch-change resets (per-peer counters,
   digests, signing keys and witness counters cleared; `lan_removed` false; `cloud_lag_since` 0), keeps
   the note (`rotation_note`, so it can hand the key on), bound when it has authority (`note_bound`: from
   now on it refuses records signed by the devices it lists, `REMOVAL_RECORDS_V2.md` section 6; a
   Wi-Fi-only device too); with a key file also the key file,
   `members_epoch`, its members (minus removed ids), `member-added` arrivals, and the Wi-Fi entries of
   members the key change removed dropped. Record-signer pins are handled as for a folder key file
   (`REMOVAL_RECORDS_V2.md` section 7): a new member's first key is pinned; a member whose key differs
   from its pin joins `unacked_members` and is reported `signer-changed` with detail `<device_id>`.

A refused `key-update` is today's outcome: the receiver reports `epoch-behind`, and as responder answers
`error` `peer-epoch-behind` (a responder that is itself removed answers `revoked`). The merge reports of
the message's records (`removal-conflict`, `removal-records-full`, `removal-refused`) come with either
answer.

Same epoch, another key (`key-mismatch`): two devices of one group can both be at epoch N with different
keys (for example one rotated while the other joined a new folder with a fresh key, or a password change
raced). A responder whose decode of a `view` from a peer in `rekey_peers` fails authentication at its own
epoch answers `error` `key-mismatch` (a new entry of `ERROR_REASONS`, after `group-mismatch`) and reports
the issue `key-mismatch` with detail `<peer device id>`. The initiator reports `key-mismatch`
`<peer device id>` on that reply, and also when its own decode of the peer's reply `view` fails
authentication for a peer in `rekey_peers`. Records were already exchanged before the view (step 2). A
peer not in `rekey_peers` keeps today's `bad-view` / `bad-peer-data` (an older build reports
`peer-refused`).

Cloud lag: a device that took the new key file over Wi-Fi may still see the folder's previous key file
before its cloud client downloads the new one. When the folder's file is the direct predecessor (same
group, epoch exactly held epoch - 1, opened with this device's wrap, and the held file's `prev_mac` chains
from its key: `folder_transport_sync._cloud_lag`), the folder run writes nothing (the held file may have
come over Wi-Fi from a device that made it up, so it is never published from here) and reports nothing,
for up to 24 hours from the first such run (`cloud_lag_since`); after that the held file is restored with
the `keyring-restored` notice as for any rollback. Older, foreign or unauthenticated files are restored
with the notice at once.

Removed devices: a kept record naming this device stops Wi-Fi sync in both roles (`removed-by-device`;
the responder answers every request `error` `revoked`; never an erase). A kept record naming a peer
revokes its entry (`lan_removed` stays as it is), and that id is refused as a peer (`revoked` /
`peer-revoked`), never gets a `key-update`, and cannot enroll again (the inviter treats it as a taken
id). A peer named only by `drop` records (a plain removal; `removal_records.plainly_removed`) is still
accepted at the hello, so that it learns it was removed: the responder answers its `features` with its
features and its `removals` with its own kept records (the peer's records are not merged, nothing is
saved), and every other request `error` `revoked`. The removed initiator merges the record naming it and
reports `removed-by-device`. A peer named by a `lost` record is refused at the hello, and so is a
`drop`-only peer whose record is older than the current key's epoch (a password change since cut it
off) or while `lan_removed` is set (a lost removal without a cloud folder also writes `drop`; the flag
does not name the device, so every removed peer is refused until the next key change; Android keeps no
such flag). These replies to a removed peer are sent without the responder's reply linger
(`transport_frames.CloseAtOnce`). A responder that learns from a `removals` request that the initiator or itself is removed answers
`error` `revoked`. A plain Wi-Fi removal (`lan_sync_peers.drop_lan_peers`) whose record this device would
not keep itself (`MAX_PER_SIGNER` or `MAX_RECORDS` reached) is refused with `removal-records-full` before
anything is written.

Accepted risk (owner's decision): no signature on the key or the handover, so a device that still holds
the old key can race a real rotation (`docs/SYNC.md` limitations). It is not widened: only epoch + 1, only
from an unrevoked, unremoved paired peer, only with a note of the new key that names neither side.

Vectors: `tests/vectors/sync/lan/messages.json` `removal_v2` (two sealed connections, frames
`lan/messages/04_*.bin` and `05_*.bin`, the `key-update` carrying the note `valid` of
`removal/rotation_notes.json`, valid and invalid plaintexts), the `key-mismatch` entry of its `errors`,
`tests/vectors/sync/removal/records.json` and `tests/vectors/sync/removal/rotation_notes.json`.

## 8. Custom item icons (2026-11-30)

`FEATURES` gains `icons`: `["collections","removal-v2","icons"]`, in this order, in the `features` request
and its answer (the message shape is unchanged; an older build ignores the extra name). Both sides record a
peer whose list contains `icons` in `icon_peers` of the stored group state (an answer without it, or
`bad-message`, removes the peer from it). Only between two such peers do the views carry custom icon
states (`ic:<item id>`, namespace `icon`, `docs/SYNC.md` "Custom icons"); otherwise each side leaves its
own icon states out of its view and drops any it receives, with no issue. A `features` exchange is due as
in section 7, except that a peer in `collection_peers` is asked once per run of the app until it is in both
`rekey_peers` and `icon_peers`. Vectors: `tests/vectors/item_icons/capability.json` (`features` messages
with the expected `icon_peer` flag) and `tests/vectors/share/collections/capability.json`
(`features_message`).
