def parse(raw: str, host: str | None) -> dict[str, object]:
    return {
        "category": "system",
        "action": "unparsed",
        "outcome": "unknown",
        "severity": 0,
    }
