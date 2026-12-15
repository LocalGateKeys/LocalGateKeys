"""Clean up: an Undo that could not restore every item says so and can be tried again."""
from __future__ import annotations

from test_feature_pack_services import env  # noqa: F401 - the shared fixture

from localvault.app.feature_pack import HygieneService
from localvault.i18n import t
from localvault.vault import VaultError


def test_partial_undo_reports_the_rest_and_keeps_it_for_a_retry(env, monkeypatch):  # noqa: F811
    controller, port, _extras, ref = env
    session = controller.session
    beta = session.create_web_login(urls=[{"url": "https://beta.test", "match": "exact_origin"}], username="b",
                                    password="pw-beta-1234567", label="Beta")
    service = HygieneService(controller, port)
    assert service.delete([ref, {"source": "credential", "id": beta}])["can_undo"] is True
    real = session.restore_deleted

    def failing(item_id):
        if item_id == beta:
            raise VaultError("busy")
        return real(item_id)

    monkeypatch.setattr(session, "restore_deleted", failing)
    first = service.undo()
    assert first["not_restored"] == 1 and first["can_undo"] is True
    assert first["message"] != t("hygiene.undone")
    assert {e["id"] for e in session._require_payload()["entries"]} == {ref["id"]}
    monkeypatch.setattr(session, "restore_deleted", real)
    second = service.undo()
    assert second["not_restored"] == 0 and second["message"] == t("hygiene.undone")
    assert {e["id"] for e in session._require_payload()["entries"]} == {ref["id"], beta}
