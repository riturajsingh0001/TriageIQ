"""JSON output helpers for TriageIQ."""

import json

from triageiq.models import Verdict


def render_json(verdict: Verdict) -> str:
    """Serialize a single Verdict to pretty-printed JSON."""
    return json.dumps(verdict.to_dict(), indent=2)


def render_batch_json(verdicts: list[Verdict]) -> str:
    """Serialize a list of Verdicts to pretty-printed JSON."""
    return json.dumps([v.to_dict() for v in verdicts], indent=2)
