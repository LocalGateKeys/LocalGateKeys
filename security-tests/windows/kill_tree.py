"""Kill a scratch app's process tree, refusing anything that is not ours (data dir under the scratch area)."""
import os
import sys
from pathlib import Path

import psutil

def _scratch_root() -> Path:
    """LGK_PENTEST_SCRATCH as a resolved absolute folder; an empty or relative value is refused."""
    raw = os.environ.get("LGK_PENTEST_SCRATCH", "")
    if not raw or not os.path.isabs(raw):
        raise SystemExit("refusing: LGK_PENTEST_SCRATCH must be set to an absolute scratch folder")
    return Path(raw).resolve()


SCRATCH = _scratch_root()


def _under_scratch(data_dir: str) -> bool:
    """True only for a non-empty absolute data dir inside SCRATCH (not a sibling that shares its prefix)."""
    if not data_dir or not os.path.isabs(data_dir):
        return False
    return Path(os.path.normcase(str(Path(data_dir).resolve()))).is_relative_to(
        Path(os.path.normcase(str(SCRATCH))))


def ours(proc: psutil.Process) -> bool:
    try:
        env = proc.environ()
    except psutil.Error:
        return False
    return _under_scratch(env.get("LOCALGATEKEYS_DATA_DIR", ""))


root = psutil.Process(int(sys.argv[1]))
if not ours(root):
    raise SystemExit(f"refusing: {root.pid} {root.exe()} has no scratch data dir")
tree = root.children(recursive=True) + [root]
for proc in tree:
    try:
        proc.kill()
    except psutil.Error:
        pass
print("killed", [p.pid for p in tree])
