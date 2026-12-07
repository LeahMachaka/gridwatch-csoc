import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from events.demo_logs import build_scenarios  # noqa: E402

LOG_DIR = ROOT / "tests" / "replay" / "logs"
SCENARIO_DIR = ROOT / "tests" / "replay" / "scenarios"
BASE_TIME = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)


def main() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    SCENARIO_DIR.mkdir(parents=True, exist_ok=True)
    for scenario_id, scenario in build_scenarios(BASE_TIME).items():
        lines = scenario.pop("lines")
        (LOG_DIR / scenario["log"]).write_text(
            "\n".join(lines) + "\n",
            encoding="utf-8",
            newline="\r\n",
        )
        (SCENARIO_DIR / f"{scenario_id}.yml").write_text(
            yaml.safe_dump(
                scenario,
                sort_keys=False,
                allow_unicode=False,
                default_flow_style=False,
            ),
            encoding="utf-8",
            newline="\r\n",
        )
    print(f"Wrote deterministic replay files to {LOG_DIR} and {SCENARIO_DIR}.")


if __name__ == "__main__":
    main()
