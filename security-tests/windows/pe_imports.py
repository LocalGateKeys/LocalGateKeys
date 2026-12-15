"""List DLL imports (normal and delay-load) of every PE in a frozen build that resolve nowhere obvious.

A name found neither next to the importing file, nor in _internal (recursively), nor in System32, nor as an
API set is reported: the loader walks the standard search order (app dir, System32, Windows, CWD, PATH)
looking for it, so a writable directory earlier in that order could supply it.
"""
import os
import sys
from collections import defaultdict
from pathlib import Path

import pefile

root = Path(sys.argv[1])
system32 = Path(os.environ["SystemRoot"]) / "System32"
local = {p.name.lower() for p in root.rglob("*") if p.suffix.lower() in (".dll", ".pyd", ".exe")}
reported = defaultdict(set)
delay = defaultdict(set)
for pe_path in root.rglob("*"):
    if pe_path.suffix.lower() not in (".dll", ".pyd", ".exe"):
        continue
    try:
        pe = pefile.PE(str(pe_path), fast_load=True)
        pe.parse_data_directories(directories=[1, 13])
    except Exception:
        continue
    for attr, sink in (("DIRECTORY_ENTRY_IMPORT", reported), ("DIRECTORY_ENTRY_DELAY_IMPORT", delay)):
        for entry in getattr(pe, attr, []) or []:
            name = entry.dll.decode(errors="replace").lower()
            if name.startswith(("api-ms-", "ext-ms-")) or name in local or (system32 / name).exists():
                continue
            sink[name].add(str(pe_path.relative_to(root)))
for title, data in (("static unresolved", reported), ("delay-load unresolved", delay)):
    print(f"== {title}")
    for name, users in sorted(data.items()):
        extra = " +%d" % (len(users) - 4) if len(users) > 4 else ""
        print(f"  {name}: {sorted(users)[:4]}{extra}")
