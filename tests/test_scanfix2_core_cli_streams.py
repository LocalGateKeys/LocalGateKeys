"""``lgk mcp`` and ``lgk run``: bounded reads of lines without a newline, and the child's PATH on Windows."""
from __future__ import annotations

import contextlib
import io
import json
import os

import pytest

from localvault.cli import mcp_server, run


class _Reads(io.StringIO):
    """Records the size of every read, to prove nothing reads a whole unbounded line."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.sizes: list[int] = []

    def readline(self, size: int = -1) -> str:  # type: ignore[override]
        self.sizes.append(size)
        return super().readline(size)

    def __iter__(self):  # pragma: no cover - the server must not iterate whole lines
        raise AssertionError("unbounded line read")


def test_mcp_oversized_line_is_refused_in_bounded_reads(monkeypatch) -> None:
    monkeypatch.setattr(mcp_server, "MAX_LINE", 64)
    ping = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"})
    stdin = _Reads("x" * 1000 + "\n" + ping + "\n" + "y" * 300)  # the last line never ends
    stdout = io.StringIO()
    server = mcp_server.McpServer(lambda request: {"ok": True})
    assert server.serve(stdin, stdout) == 0
    replies = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert replies[0]["error"]["message"] == "Message too large"
    assert replies[1]["id"] == 7
    assert replies[2]["error"]["message"] == "Message too large"
    assert len(replies) == 3
    assert all(0 < size <= 65 for size in stdin.sizes)


def test_mcp_line_of_exactly_the_limit_is_read(monkeypatch) -> None:
    ping = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    monkeypatch.setattr(mcp_server, "MAX_LINE", len(ping) + 1)
    stdout = io.StringIO()
    mcp_server.McpServer(lambda request: {"ok": True}).serve(io.StringIO(ping + "\n"), stdout)
    assert json.loads(stdout.getvalue())["id"] == 1


class _Source(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.sizes: list[int] = []

    def readline(self, size: int | None = -1) -> bytes:  # type: ignore[override]
        self.sizes.append(size)
        return super().readline(size)


@pytest.mark.parametrize("offset", [0, 1, 7, 15, 16, 17, 31])
def test_pump_masks_a_secret_split_across_bounded_reads(monkeypatch, offset: int) -> None:
    monkeypatch.setattr(run, "PUMP_CHUNK", 16)
    secret = b"S3cret-Value-42!"
    data = b"a" * (40 + offset) + secret + b"b" * 50 + b"\nnext " + secret + b"\n" + b"tail-without-newline"
    source, sink = _Source(data), io.BytesIO()
    run._pump(source, sink, [secret])
    out = sink.getvalue()
    assert secret not in out
    assert out == data.replace(secret, run.MASK.encode())
    assert all(size == 16 for size in source.sizes)



@pytest.mark.parametrize("offset", range(0, 24))
def test_pump_masks_overlapping_secrets_across_bounded_reads(monkeypatch, offset: int) -> None:
    # Two hidden values that overlap: the run is held back whole, so no tail of the second one gets out.
    monkeypatch.setattr(run, "PUMP_CHUNK", 16)
    first, second = b"abcdefgh12", b"12XYZWVUTS"
    data = b"a" * (20 + offset) + b"abcdefgh12XYZWVUTS" + b"b" * 60 + b"\n"
    source, sink = _Source(data), io.BytesIO()
    run._pump(source, sink, sorted([first, second], key=len, reverse=True))
    out = sink.getvalue()
    for fragment in (b"XYZWVUTS", b"YZWVUTS", b"ZWVUTS", b"abcdefgh"):
        assert fragment not in out


def test_pump_keeps_draining_after_the_sink_closes(monkeypatch) -> None:
    monkeypatch.setattr(run, "PUMP_CHUNK", 8)

    class Closed(io.BytesIO):
        def write(self, data):  # noqa: ANN001
            raise OSError("closed")

    source = _Source(b"x" * 100 + b"\n" + b"y" * 100)
    run._pump(source, Closed(), [b"never-there"])
    assert source.read() == b""  # everything was read


@pytest.mark.skipif(os.name != "nt", reason="Windows environment names")
def test_run_finds_the_program_on_the_path_the_child_gets(monkeypatch, tmp_path) -> None:
    seen: dict[str, object] = {}

    def which(name, path=None):  # noqa: ANN001
        seen["path"] = path
        return None

    class Child:
        returncode = 0

        def wait(self, *args, **kwargs):  # noqa: ANN001
            return 0

    monkeypatch.setattr(run.shutil, "which", which)
    monkeypatch.setattr(run, "build_environment",
                        lambda environ, values, forward: ({"Path": str(tmp_path), "SYSTEMROOT": "C:\\Windows"}, []))
    monkeypatch.setattr(run.subprocess, "Popen", lambda *args, **kwargs: Child())
    with contextlib.suppress(Exception):  # only the PATH lookup matters here
        run.run_command(["tool"], lambda request: {"ok": True}, env_file=None, masking=False,
                        out=io.StringIO(), err=io.StringIO())
    assert seen["path"] == str(tmp_path)
