from django.conf import settings

from events.detection.engine import DetectionEngine
from events.detection.rules import load_rules
from events.detection.state import get_store

_engine: DetectionEngine | None = None


def get_engine() -> DetectionEngine:
    global _engine
    if _engine is None:
        rules = load_rules(settings.RULES_DIR)
        _engine = DetectionEngine(rules, get_store())
    return _engine


def reset_engine() -> None:
    global _engine
    _engine = None
