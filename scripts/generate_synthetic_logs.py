from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
LOG_DIR = ROOT / "tests" / "replay" / "logs"
SCENARIO_DIR = ROOT / "tests" / "replay" / "scenarios"
HOST = "NetworkSec-Lab"
BASE_TIME = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)


def iso_timestamp(offset_seconds: int) -> str:
    return (BASE_TIME + timedelta(seconds=offset_seconds)).isoformat(
        timespec="seconds"
    )


def linux_line(offset_seconds: int, message: str) -> str:
    return f"{iso_timestamp(offset_seconds)} {HOST} {message}"


def web_line(
    offset_seconds: int,
    src_ip: str,
    path: str,
    status: int,
    *,
    user: str = "-",
) -> str:
    timestamp = BASE_TIME + timedelta(seconds=offset_seconds)
    access_time = timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")
    combined = (
        f'{src_ip} - {user} [{access_time}] "GET {path} HTTP/1.1" '
        f'{status} 128 "-" "NetworkSec-Lab/1.0"'
    )
    return linux_line(offset_seconds, combined)


def expected(rule_id: str, group_key: str) -> dict[str, str]:
    return {"rule_id": rule_id, "group_key": group_key}


def build_scenarios() -> dict[str, dict]:
    scenarios = {}
    lines = []
    for index in range(8):
        lines.append(
            linux_line(
                index * 6,
                f"sshd[1000]: Failed password for alice from "
                f"203.0.113.10 port {5000 + index} ssh2",
            )
        )
    scenarios["ssh_bruteforce"] = {
        "name": "SSH brute force",
        "description": "Repeated failed SSH logins for one account and address.",
        "source_type": "linux_auth",
        "host": HOST,
        "log": "ssh_bruteforce.log",
        "expect_alerts": [
            expected("LNX-001", "src_ip=203.0.113.10,user=alice")
        ],
        "lines": lines,
    }

    lines = [
        linux_line(
            index * 7,
            f"sshd[1100]: Failed password for user{index} from "
            f"198.51.100.10 port {5100 + index} ssh2",
        )
        for index in range(7)
    ]
    scenarios["password_spraying"] = {
        "name": "SSH password spraying",
        "description": "One failed login for each of seven accounts from one address.",
        "source_type": "linux_auth",
        "host": HOST,
        "log": "password_spraying.log",
        "expect_alerts": [expected("LNX-002", "src_ip=198.51.100.10")],
        "lines": lines,
    }

    lines = [
        *[
            linux_line(
                index * 5,
                f"sshd[1200]: Failed password for deploy from "
                f"203.0.113.20 port {5200 + index} ssh2",
            )
            for index in range(6)
        ],
        linux_line(
            35,
            "sshd[1201]: Accepted password for deploy from "
            "203.0.113.20 port 5220 ssh2",
        ),
    ]
    scenarios["success_after_failures"] = {
        "name": "Successful login after repeated failures",
        "description": "An accepted SSH login follows repeated failures.",
        "source_type": "linux_auth",
        "host": HOST,
        "log": "success_after_failures.log",
        "expect_alerts": [
            expected("LNX-001", "src_ip=203.0.113.20,user=deploy"),
            expected("LNX-003", "src_ip=203.0.113.20,user=deploy"),
        ],
        "lines": lines,
    }

    lines = [
        linux_line(
            index * 10,
            "sudo[1300]: pam_unix(sudo:auth): authentication failure; "
            "logname=alice uid=1000 euid=0 tty=/dev/pts/0 ruser=alice "
            "user=alice",
        )
        for index in range(3)
    ]
    scenarios["sudo_failures"] = {
        "name": "Repeated sudo failures",
        "description": "Three sudo authentication failures by one account.",
        "source_type": "linux_auth",
        "host": HOST,
        "log": "sudo_failures.log",
        "expect_alerts": [expected("LNX-004", "user=alice")],
        "lines": lines,
    }

    scenarios["new_user"] = {
        "name": "New local user",
        "description": "A local account is created.",
        "source_type": "linux_auth",
        "host": HOST,
        "log": "new_user.log",
        "expect_alerts": [expected("LNX-005", "user=buildbot")],
        "lines": [
            linux_line(
                0,
                "useradd[1400]: new user: name=buildbot, UID=1002, "
                "GID=1002, home=/home/buildbot, shell=/bin/bash",
            )
        ],
    }

    scenarios["web_scan"] = {
        "name": "Web scanner burst",
        "description": "Thirty not found responses arrive within forty seconds.",
        "source_type": "web_access",
        "host": HOST,
        "log": "web_scan.log",
        "expect_alerts": [expected("WEB-001", "src_ip=203.0.113.30")],
        "lines": [
            web_line(index, "203.0.113.30", f"/missing/{index}", 404)
            for index in range(30)
        ],
    }

    scenarios["sqli"] = {
        "name": "SQL injection requests",
        "description": "SQL injection patterns appear in request paths.",
        "source_type": "web_access",
        "host": HOST,
        "log": "sqli.log",
        "expect_alerts": [expected("WEB-002", "src_ip=198.51.100.30")],
        "lines": [
            web_line(
                0,
                "198.51.100.30",
                "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
                200,
            ),
            web_line(
                5,
                "198.51.100.30",
                "/item?id=1%20OR%201=1",
                200,
            ),
            web_line(
                10,
                "198.51.100.30",
                "/q?x=1;SELECT%20SLEEP(5)",
                200,
            ),
        ],
    }

    scenarios["traversal"] = {
        "name": "Directory traversal requests",
        "description": "Traversal payloads appear in request paths.",
        "source_type": "web_access",
        "host": HOST,
        "log": "traversal.log",
        "expect_alerts": [expected("WEB-003", "src_ip=203.0.113.40")],
        "lines": [
            web_line(
                0,
                "203.0.113.40",
                "/../../../../etc/passwd",
                404,
            ),
            web_line(
                5,
                "203.0.113.40",
                "/files?name=..%2f..%2f..%2fetc%2fpasswd",
                404,
            ),
            web_line(
                10,
                "203.0.113.40",
                "/download?f=%2e%2e%2f%2e%2e%2fwindows%2fwin.ini",
                404,
            ),
        ],
    }

    lines = [
        linux_line(
            0,
            "sshd[1500]: Accepted publickey for alice from "
            "203.0.113.50 port 5300 ssh2",
        ),
        linux_line(
            60,
            "sshd[1501]: Accepted password for bob from "
            "198.51.100.50 port 5301 ssh2",
        ),
        linux_line(
            120,
            "sshd[1502]: Failed password for root from "
            "203.0.113.51 port 5302 ssh2",
        ),
        linux_line(
            1200,
            "sshd[1503]: Failed password for guest from "
            "198.51.100.51 port 5303 ssh2",
        ),
        linux_line(
            1260,
            "sudo[1504]: alice : TTY=pts/0 ; PWD=/home/alice ; "
            "USER=root ; COMMAND=/usr/bin/id",
        ),
        linux_line(
            1320,
            "sshd[1505]: Accepted password for carol from "
            "203.0.113.52 port 5304 ssh2",
        ),
    ]
    scenarios["benign_linux"] = {
        "name": "Benign Linux activity",
        "description": "Normal logins, isolated failures, and sudo use.",
        "source_type": "linux_auth",
        "host": HOST,
        "log": "benign_linux.log",
        "expect_alerts": [],
        "lines": lines,
    }

    lines = []
    for index in range(50):
        status = 200 if index % 2 == 0 else 304
        lines.append(
            web_line(
                index * 12,
                f"203.0.113.{60 + index % 10}",
                f"/assets/page-{index}.html",
                status,
            )
        )
    for offset, ip, path in (
        (90, "198.51.100.60", "/not-found/a"),
        (300, "198.51.100.61", "/not-found/b"),
        (600, "198.51.100.62", "/not-found/c"),
    ):
        lines.append(web_line(offset, ip, path, 404))
    lines.sort()
    scenarios["benign_web"] = {
        "name": "Benign web activity",
        "description": "Normal successful requests and scattered not found responses.",
        "source_type": "web_access",
        "host": HOST,
        "log": "benign_web.log",
        "expect_alerts": [],
        "lines": lines,
    }
    return scenarios


def main() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    SCENARIO_DIR.mkdir(parents=True, exist_ok=True)
    for scenario_id, scenario in build_scenarios().items():
        (LOG_DIR / scenario["log"]).write_text(
            "\n".join(scenario.pop("lines")) + "\n",
            encoding="utf-8",
        )
        (SCENARIO_DIR / f"{scenario_id}.yml").write_text(
            yaml.safe_dump(
                scenario,
                sort_keys=False,
                allow_unicode=False,
                default_flow_style=False,
            ),
            encoding="utf-8",
        )
    print(f"Wrote deterministic replay files to {LOG_DIR} and {SCENARIO_DIR}.")


if __name__ == "__main__":
    main()
