"""Strength line under a new master password (unlock screen, change and recovery; audit H4).

Uses the same local estimator as stored passwords (``password_tools.estimate_strength``): nothing leaves the PC.
"""
from __future__ import annotations

from typing import Any

from ..i18n import t
from ..password_tools import estimate_strength, scrubbed_copies, strength_label
from ..secret_text import SecretText, scrub_text

MIN_LENGTH = 12


def master_strength(password: str) -> dict[str, Any]:
    """``{score 0-4, label, hint}``; a password shorter than 12 characters is never above "Weak"."""
    if not password:
        return {"score": 0, "label": "", "hint": t("masterStrength.tip")}
    estimate = estimate_strength(password)
    score = int(estimate.score)
    if len(password) < MIN_LENGTH:
        return {"score": min(score, 1), "label": strength_label(min(score, 1)), "hint": t("masterStrength.tooShort")}
    if score >= 3:
        hint = t("masterStrength.good")
    else:
        hint = estimate.warning or next(iter(estimate.suggestions), "") or t("masterStrength.tip")
    return {"score": score, "label": strength_label(score), "hint": hint}


def master_strength_secret(secret: SecretText) -> dict[str, Any]:
    """``master_strength`` of a ``SecretText`` (it stays the caller's to wipe).

    The estimator works on text, so the password is decoded straight from the wipeable buffer into one
    private ``str``; that copy and every copy the estimator derives from it are overwritten before this
    returns (``scrubbed_copies``).  The result holds none of the password.
    """
    text = secret.buffer.decode("utf-8")
    try:
        with scrubbed_copies():
            result = master_strength(text)
        return dict(result)
    finally:
        scrub_text(text)
