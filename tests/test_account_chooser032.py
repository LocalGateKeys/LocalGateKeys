import ast
import importlib
from pathlib import Path

AGENT_SOURCE = Path(__file__).resolve().parents[1] / "src" / "localvault" / "agent.py"


def test_agent_parses():
    ast.parse(AGENT_SOURCE.read_text(encoding="utf-8"))


def test_agent_module_imports():
    module = importlib.import_module("localvault.agent")
    assert Path(module.__file__).resolve() == AGENT_SOURCE.resolve()
