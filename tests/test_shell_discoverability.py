from __future__ import annotations

import dataclasses
from types import SimpleNamespace

import pytest

from localvault.app.catalog import SHELL_LABELS, CatalogItemRef, _summary_title


def test_shell_vocabulary_explains_profile_scoped_browse_and_setup() -> None:
    assert SHELL_LABELS["all"] == "All items"
    assert SHELL_LABELS["web"] == "Browser"
    assert SHELL_LABELS["desktop"] == "Desktop"
    assert SHELL_LABELS["connections"] == "Browser extension"
    assert SHELL_LABELS["search"] == "Search this profile"
    assert SHELL_LABELS["recovery"] == "Backups & recovery"


def test_mixed_shell_rows_keep_an_explicit_owner_reference() -> None:
    # The same id in both services must stay two different rows: the source is part of the identity.
    credential = CatalogItemRef(source="credential", id="same-id", kind="web")
    typed = CatalogItemRef(source="typed", id="same-id", kind="web")
    assert credential != typed
    assert len({credential, typed}) == 2
    assert CatalogItemRef(source="typed", id="same-id", kind="web") == typed
    # Frozen: a row cannot be re-pointed at the other service after it was built.
    with pytest.raises(dataclasses.FrozenInstanceError):
        typed.source = "credential"


def test_summary_title_supports_both_metadata_summary_shapes() -> None:
    assert _summary_title(SimpleNamespace(label="Credential")) == "Credential"
    assert _summary_title(SimpleNamespace(title="Typed item")) == "Typed item"


