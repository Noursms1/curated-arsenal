# -*- coding: utf-8 -*-
"""What the review screen shows is a preview, and it is bound to its inputs.

Before a submission is sent, the screen tells the researcher what the verdict is
likely to be. That sentence is useful and it is not a verdict: it is a guess made
from the inputs as they stand, by the engine as it stands, at a time that is now
past. Three things can move under it - the inputs, the engine, and the program's
policy - and the first two are recorded here so the preview can say when it has
gone stale instead of quietly becoming wrong.

A preview can never be printed as a verdict: ``refuse_as_verdict`` raises for any
caller that tries. The two records are different shapes on purpose, so a screen
cannot pass one off as the other by accident.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from engine.observation import canonical

SCHEMA = "arsenal-preview/1"


class PreviewIsNotVerdict(ValueError):
    """A preview was about to be used as a verdict."""


def inputs_hash(inputs: Any) -> str:
    return canonical.digest(inputs)


def build(inputs: Any, prediction: Dict[str, Any], *, engine_version: str,
          at: str) -> Dict[str, Any]:
    """A prediction about a submission, with the inputs it was made from."""
    record = {
        "schema": SCHEMA,
        "inputs_hash": inputs_hash(inputs),
        "engine_version": engine_version,
        "at": at,
        "prediction": dict(prediction or {}),
        "is_a_verdict": False,
        "sentence": ("a preview of what the verdict would be if nothing changed; "
                     "it is not a verdict and it is void the moment an input does"),
    }
    return record


def current(preview: Dict[str, Any], inputs: Any) -> bool:
    """Whether this preview still describes these inputs and this engine."""
    from engine.observation import pins as pins_model

    if not isinstance(preview, dict) or preview.get("schema") != SCHEMA:
        return False
    if preview.get("inputs_hash") != inputs_hash(inputs):
        return False
    return preview.get("engine_version") == pins_model.engine_version()


def stale_reason(preview: Dict[str, Any], inputs: Any) -> Optional[str]:
    """Why the preview no longer holds, in one sentence, or None when it does."""
    from engine.observation import pins as pins_model

    if not isinstance(preview, dict) or preview.get("schema") != SCHEMA:
        return "this is not a preview"
    if preview.get("inputs_hash") != inputs_hash(inputs):
        return "an input changed since this preview was made"
    if preview.get("engine_version") != pins_model.engine_version():
        return "the engine changed since this preview was made"
    return None


def refuse_as_verdict(preview: Any) -> None:
    """Always raises. A preview is not a verdict, whatever it says."""
    raise PreviewIsNotVerdict(
        "a preview predicts a verdict from inputs that can change; it is not a verdict "
        "and cannot be recorded or quoted as one")
