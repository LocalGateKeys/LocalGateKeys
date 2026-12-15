"""Share packages, licence keys and links, the signed update feed, otpauth URIs, lgk:// refs, JWTs, key files,
Shamir shares and strict JSON."""
from __future__ import annotations

import base64
import hashlib
import json
import time

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from engine import Target
from localvault import keyfile, lgk_refs, licence_link, licensing, share, sss, strict_json, totp, updates
from localvault import jwt_view

NOW = int(time.time())


# ------------------------------------------------------------- share (.lgkshare)
def _fast_hash(secret, salt, **kw):
    return hashlib.sha256(b"share|" + bytes(secret) + bytes(salt)).digest()


share.hash_secret_raw = _fast_hash  # the KDF is not under test; every check around it is
CODE = share.generate_code()
ITEM = {"kind": "web", "title": "Example", "origin": "https://example.com", "username": "alice",
        "password": "pw-1", "notes": "n", "totp_secret": "JBSWY3DPEHPK3PXP", "custom_fields": [{"name": "a", "value": "b"}]}


def _share_seeds() -> list[bytes]:
    return [share.seal(ITEM, CODE, sender="Phone", now=NOW),
            share.seal(ITEM, CODE, sender="", now=NOW, expires=NOW + 60, one_use=True)]


def share_file(data: bytes):
    """A received file: read_header, then open with the right code (only the seed's own tag can pass)."""
    hdr = share.read_header(data)
    share.open_package(data, CODE, now=NOW + 1)
    return hdr


SALT = b"s" * 16
NONCE = b"n" * 12


def _share_payload_seeds() -> list[bytes]:
    p1 = {"version": 1, "created_at": NOW, "expires_at": NOW + 3600, "item": share._clean_item(ITEM)}
    p2 = dict(p1, one_use=True)
    return [share._canonical(p1), share._canonical(p2)]


def share_payload(data: bytes):
    """Post-decrypt payload parser: a sender who knows the code (it is the sender's own file)."""
    header = {"format": share.FORMAT, "version": share.VERSION, "id": "6f1c2a2e-1e4b-4b1a-9d6e-3f1a2b3c4d5e",
              "sender": "x", "kdf": {**share.KDF, "salt": base64.b64encode(SALT).decode()},
              "nonce": base64.b64encode(NONCE).decode()}
    ct = AESGCM(share._key(CODE, SALT)).encrypt(NONCE, data, share._aad(header))
    blob = share._canonical({**header, "ciphertext": base64.b64encode(ct).decode()})
    if len(blob) > share.MAX_PACKAGE:
        return None
    out = share.open_package(blob, CODE, now=NOW + 1)
    share.stored_form(out["item"])
    return out


# ------------------------------------------------------------- licences
LIC_KEY = ed25519.Ed25519PrivateKey.generate()
LIC_PUB = LIC_KEY.public_key().public_bytes_raw()
LIC_KID = hashlib.sha256(LIC_PUB).digest()[:8].hex()
LIC_KEYS = {LIC_KID: base64.b64encode(LIC_PUB).decode()}


def _bundle(lic: dict) -> dict:
    sig = base64.b64encode(LIC_KEY.sign(updates.canonical_json(lic))).decode()
    return {"license": lic, "signature": {"alg": "Ed25519", "key_id": LIC_KID, "signature": sig}}


LIC = {"format": 1, "license_id": "lic_0123456789abcdef", "edition": "pro", "name": "Alice", "email": "a@example.com",
       "issued_at": "2026-11-01", "updates_until": "2027-11-01"}


def _licence_seeds() -> list[bytes]:
    b = _bundle(LIC)
    paste = licensing.encode_paste(b)
    return [paste.encode(), json.dumps(b).encode(),
            (licence_link.INSTALL_PREFIX + paste).encode()]


_LIC_SEED_SIG = _bundle(LIC)["signature"]["signature"]


def licence_text(data: bytes):
    text = data.decode("utf-8", "surrogateescape")
    if text.lower().startswith(licence_link.INSTALL_PREFIX):
        text = licence_link.key_from_link(text)
    bundle = licensing.parse_license_text(text)
    licensing.newer_format(bundle, LIC_KEYS)
    lic = licensing.verify_bundle(bundle, LIC_KEYS)
    return (bundle, lic)


def _licence_oracle(data: bytes, result) -> str | None:
    bundle, lic = result
    signed = _bundle(bundle["license"]) if isinstance(bundle.get("license"), dict) else None
    # accepted licence fields must be exactly the signed seed's (the only valid signature we hold)
    if (lic.license_id, lic.name, lic.email, str(lic.issued_at), str(lic.updates_until)) != (
            LIC["license_id"], LIC["name"], LIC["email"], LIC["issued_at"], LIC["updates_until"]):
        return f"licence accepted with changed fields {lic!r} {signed is not None}"
    return None


def licence_signed(data: bytes):
    """Post-signature licence checks: the licence dict is signed by the (test) key, so only shape checks remain."""
    lic = strict_json.strict_loads(data)
    try:
        b = _bundle(lic)
    except (TypeError, ValueError):
        return None
    return licensing.verify_bundle(b, LIC_KEYS)


# ------------------------------------------------------------- update feed
FEED_KEY = ed25519.Ed25519PrivateKey.generate()
FEED_KEYS = {"test-2026": FEED_KEY.public_key()}
MANIFEST = {"format": updates.MANIFEST_FORMAT, "version": 1, "app_version": "0.5.1", "published": "2026-11-20T10:00:00Z",
            "min_supported_version": "0.3.0", "notes_url": "https://example.invalid/notes",
            "artifacts": [{"name": "LocalGateKeys-0.5.1.msix", "sha256": "a" * 64, "size": 1234,
                           "url": "https://example.invalid/a.msix"}], "sequence": 7}


def _sign_manifest(m) -> bytes:
    sig = base64.b64encode(FEED_KEY.sign(updates.canonical_json(m))).decode()
    return json.dumps({"manifest": m, "signature": {"alg": "Ed25519", "key_id": "test-2026", "signature": sig}}).encode()


def feed_raw(data: bytes):
    m = updates._verify_bundle(data, FEED_KEYS)
    return m


def _feed_oracle(data: bytes, m) -> str | None:
    return None if m == MANIFEST else f"feed accepted with a changed manifest: {m!r}"[:400]


def feed_signed(data: bytes):
    m = strict_json.strict_loads(data)
    try:
        raw = _sign_manifest(m)
    except (TypeError, ValueError):
        return None
    out = updates._verify_bundle(raw, FEED_KEYS)
    for f in ("app_version", "min_supported_version"):
        updates._parse_version(out[f])
    return out


def _rev_seeds():
    return [json.dumps({"format": updates.REVOCATIONS_FORMAT_VERSION, "published": "2026-11-20T10:00:00Z",
                        "revoked": ["lgk_0123456789ABCDEFGHJKMNPQRS"]}).encode()]


def revocations(data: bytes):
    m = strict_json.strict_loads(data)
    updates.validate_revocations(m)
    return m


# ------------------------------------------------------------- small text parsers
def otpauth(data: bytes):
    uri = data.decode("utf-8", "surrogateescape")
    r = totp.parse_otpauth_uri(uri)
    totp.generate_totp(r["secret"], digits=r["digits"], period=r["period"], algorithm=r["algorithm"], for_time=NOW) \
        if "for_time" in totp.generate_totp.__code__.co_varnames else None
    return r


def _otp_seeds():
    return [b"otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            b"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256",
            b"otpauth://totp/%E2%82%AC?secret=jbsw%20y3dp&algorithm=sha512&digits=6"]


def migration(data: bytes):
    return totp.parse_migration_uri(data.decode("utf-8", "surrogateescape"))


def _mig_seeds():
    # one account: secret, name, issuer, algorithm SHA1, digits 6, type TOTP
    def field(n, w, p):
        def varint(v):
            out = b""
            while True:
                b = v & 0x7F; v >>= 7
                out += bytes([b | (0x80 if v else 0)])
                if not v:
                    return out
        tag = varint((n << 3) | w)
        return tag + (varint(p) if w == 0 else varint(len(p)) + p)
    acct = field(1, 2, b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a") + field(2, 2, b"alice") + field(3, 2, b"Ex") \
        + field(4, 0, 1) + field(5, 0, 1) + field(6, 0, 2)
    payload = field(1, 2, acct) + field(2, 0, 1) + field(3, 0, 1) + field(4, 0, 0)
    import urllib.parse
    return [("otpauth-migration://offline?data=" + urllib.parse.quote(base64.b64encode(payload).decode())).encode()]


def refs(data: bytes):
    r = lgk_refs.parse(data.decode("utf-8", "surrogateescape"))
    items = [lgk_refs.RefItem("id-1", "Example", "web", True, lambda f: "v"),
             lgk_refs.RefItem("id-2", "Example", "web", True, lambda f: None)]
    try:
        lgk_refs.resolve(r, items)
    except lgk_refs.RefError:
        pass
    return r


def jwt(data: bytes):
    return jwt_view.decode_jwt(data.decode("utf-8", "surrogateescape"))


def _jwt_seeds():
    def b(x):
        return base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b"=").decode()
    return [f"{b({'alg': 'HS256', 'typ': 'JWT'})}.{b({'sub': '1', 'iat': 1, 'exp': 99999999999})}.sig".encode()]


def key_file(data: bytes):
    k = keyfile.key_material(data)
    keyfile.key_from_bytes(data)
    return k


def _kf_seeds():
    return [keyfile.new_keepass_xml_v2(), b"<?xml version='1.0'?><KeyFile><Meta><Version>1.00</Version></Meta>"
            b"<Key><Data>" + base64.b64encode(b"k" * 32) + b"</Data></Key></KeyFile>", b"a" * 64, b"b" * 32]


def shamir(data: bytes):
    n = data[0] % 7 if data else 0
    shares = [data[1 + i * sss.SHARE_LEN: 1 + (i + 1) * sss.SHARE_LEN] for i in range(n)]
    return sss.combine(shares)


def _sss_seeds():
    shares = sss.split(b"s" * 32, k=2, n=3)
    return [bytes([3]) + b"".join(shares)]


def strict(data: bytes):
    return strict_json.strict_loads(data)


TARGETS = {
    "share_file": Target("share_file", share_file, _share_seeds, (share.ShareError,), kind="json"),
    "share_payload": Target("share_payload", share_payload, _share_payload_seeds, (share.ShareError,), kind="json"),
    "licence_text": Target("licence_text", licence_text, _licence_seeds, (licensing.LicenseError,), kind="json",
                           oracle=_licence_oracle),
    "licence_signed": Target("licence_signed", licence_signed, lambda: [json.dumps(LIC).encode()],
                             (licensing.LicenseError, ValueError), kind="json"),
    "feed_raw": Target("feed_raw", feed_raw, lambda: [_sign_manifest(MANIFEST)], (updates.UpdateCheckError,),
                       kind="json", oracle=_feed_oracle),
    "feed_signed": Target("feed_signed", feed_signed, lambda: [json.dumps(MANIFEST).encode()],
                          (updates.UpdateCheckError, ValueError), kind="json"),
    "revocations": Target("revocations", revocations, _rev_seeds, (updates.UpdateCheckError, ValueError), kind="json"),
    "otpauth": Target("otpauth", otpauth, _otp_seeds, (totp.TotpError,)),
    "otp_migration": Target("otp_migration", migration, _mig_seeds, (totp.TotpError,)),
    "lgk_refs": Target("lgk_refs", refs, lambda: [b"lgk://Example/password", b"lgk://id-1/totp", b"lgk://a%2Fb/user"],
                       (lgk_refs.RefError,)),
    "jwt": Target("jwt", jwt, _jwt_seeds, ()),
    "keyfile": Target("keyfile", key_file, _kf_seeds, (keyfile.KeyFileError,)),
    "sss": Target("sss", shamir, _sss_seeds, (sss.SSSError,)),
    "strict_json": Target("strict_json", strict, lambda: [b'{"a":[1,2.5,"x",null,true,{"b":-0}]}'], (ValueError,),
                          kind="json"),
}
