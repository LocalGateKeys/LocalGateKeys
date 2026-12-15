"""Offline setup step: add a TOTP secret to the scratch vault's first login (TOTP editing is Pro-gated in the UI)."""
import json
import sys
from pathlib import Path

from localvault.totp import parse_otpauth_uri
from localvault.vault import unlock_vault

vault_path, secrets_path = Path(sys.argv[1]), Path(sys.argv[2])
s = json.loads(secrets_path.read_text())
session = unlock_vault(vault_path, s["master"])
entry = session.all_entries()[0]
totp = parse_otpauth_uri(f"otpauth://totp/Pentest:{s['user']}?secret={s['totp']}&issuer=Pentest")
print("set", session.set_entry_extras(entry["id"], totp=dict(totp)))
session.save()
session.lock()
