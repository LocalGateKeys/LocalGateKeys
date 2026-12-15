"""SSH agent: a host-bound connection signs only user-authentication requests of its own session."""
from __future__ import annotations

from types import SimpleNamespace as NS

import test_ssh_agent_server as tsrv
from test_ssh_agent_server import FakeHandle, FakeService, _frames, _replies

from localvault.ssh_agent import protocol as p
from localvault.ssh_agent import server as srv

fake = tsrv.fake  # the fixture


def _userauth(session_id: bytes) -> bytes:
    return (p.ssh_string(session_id) + bytes((p.SSH_MSG_USERAUTH_REQUEST,)) + p.ssh_string(b"git")
            + p.ssh_string(b"ssh-connection") + p.ssh_string(b"publickey"))


def test_is_userauth_for() -> None:
    assert p.is_userauth_for(_userauth(b"SID"), b"SID")
    assert not p.is_userauth_for(_userauth(b"SID2"), b"SID")
    assert not p.is_userauth_for(p.ssh_string(b"SID") + b"\x33rest", b"SID")  # not message 50
    assert not p.is_userauth_for(p.ssh_string(b"SID") + b"\x32", b"SID")  # nothing after the message number
    assert not p.is_userauth_for(b"SSHSIG...", b"SID")
    assert not p.is_userauth_for(_userauth(b""), b"")


def _serve(*messages: p.AgentMessage) -> tuple[list[int], FakeService]:
    service = FakeService()
    server = srv.SshAgentServer("pipe", service)
    handle = FakeHandle(1)
    for frame in _frames(*messages):
        handle.incoming.put(frame)
    handle.incoming.put(None)
    server._identify = lambda pid: NS(pid=pid)
    server._serve(handle)
    return [r.type for r in _replies(bytes(handle.written))], service


def test_bound_connection_refuses_data_of_another_session(fake) -> None:
    bind = p.AgentMessage(p.EXTENSION, extension=p.SESSION_BIND, bind=p.SessionBind(b"HK", b"SID", b"good", False))
    types, service = _serve(bind,
                            p.AgentMessage(p.SIGN_REQUEST, key_blob=b"BLOB", data=_userauth(b"OTHER"), flags=2),
                            p.AgentMessage(p.SIGN_REQUEST, key_blob=b"BLOB", data=b"SSHSIG-git-commit", flags=2),
                            p.AgentMessage(p.SIGN_REQUEST, key_blob=b"BLOB", data=_userauth(b"SID"), flags=2))
    assert types == [p.SUCCESS, p.FAILURE, p.FAILURE, p.SIGN_RESPONSE]
    assert [s[1] for s in service.signed] == [_userauth(b"SID")]  # the service never saw the other two


def test_unbound_connection_still_reaches_the_service(fake) -> None:
    # no bind (older ssh, ssh-keygen -Y sign): the service always asks and never remembers
    types, service = _serve(p.AgentMessage(p.SIGN_REQUEST, key_blob=b"BLOB", data=b"SSHSIG-git-commit", flags=2))
    assert types == [p.SIGN_RESPONSE] and service.signed[0][4] is None


def test_refused_bind_leaves_the_connection_unbound(fake) -> None:
    bind = p.AgentMessage(p.EXTENSION, extension=p.SESSION_BIND, bind=p.SessionBind(b"HK", b"SID", b"bad", False))
    types, service = _serve(bind, p.AgentMessage(p.SIGN_REQUEST, key_blob=b"BLOB", data=b"D", flags=2))
    assert types == [p.FAILURE, p.SIGN_RESPONSE] and service.signed[0][4] is None
