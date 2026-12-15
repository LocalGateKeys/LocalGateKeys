"""The app runs without Tk: importing the entry point and the WebView UI must never load tkinter."""
import subprocess
import sys

CODE = r"""
import sys
sys.modules['tkinter'] = None  # any 'import tkinter' now raises ImportError
import pkgutil, importlib, localvault
count = 0
for m in pkgutil.walk_packages(localvault.__path__, 'localvault.', onerror=lambda n: print('ERR', n, 'walk failed')):
    name = m.name
    if name.endswith('.__main__'):
        continue  # entry scripts: importing one runs the program (and exits)
    count += 1
    try:
        importlib.import_module(name)
    except ImportError as exc:
        if 'tkinter' in str(exc) or 'NoneType' in str(exc) or 'halted' in str(exc):
            print('TK', name)
        else:
            print('ERR', name, type(exc).__name__, exc)
    except BaseException as exc:  # a Tk root made at import time fails here (TclError, RuntimeError)
        print('ERR', name, type(exc).__name__, exc)
print('DONE', count)
"""


def test_every_module_imports_without_tkinter():
    out = subprocess.run([sys.executable, "-c", CODE], capture_output=True, text=True, timeout=180)
    log = out.stdout + out.stderr
    lines = out.stdout.splitlines()
    assert out.returncode == 0, log
    assert [line for line in lines if line.startswith(("TK", "ERR"))] == [], log
    # The sweep reached the end (a module that exits or kills the process would stop it early).
    done = [line for line in lines if line.startswith("DONE ")]
    assert done and int(done[0].split()[1]) > 50, log
