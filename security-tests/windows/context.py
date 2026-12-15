"""Print the bytes around each hit of one secret in a fresh dump of one scratch process (secret masked)."""
import json
import os
import re
import sys
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).parent))
from memscan import dump, ours  # noqa: E402

pid, secrets_path, name, out = int(sys.argv[1]), sys.argv[2], sys.argv[3], Path(sys.argv[4])
proc = psutil.Process(pid)
root = proc
while not ours(root) and root.parent() is not None:
    root = root.parent()
if not ours(root):
    raise SystemExit("refusing")
secret = json.load(open(secrets_path))[name]
dump(pid, out)
blob = out.read_bytes()
out.unlink()
for enc in ("utf-8", "utf-16-le"):
    needle = secret.encode(enc)
    for m in re.finditer(re.escape(needle), blob):
        a, b = max(0, m.start() - 160), m.end() + 80
        ctx = blob[a:b].replace(needle, b"<SECRET>" if enc == "utf-8" else "<SECRET>".encode("utf-16-le"))
        if enc == "utf-16-le":
            ctx = ctx.decode("utf-16-le", "replace").encode("ascii", "replace")
        printable = re.sub(rb"[^\x20-\x7e]", b".", ctx)
        print(enc, hex(m.start()), printable.decode())
