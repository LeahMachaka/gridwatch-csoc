from datetime import datetime, timedelta, timezone

HOST = "NetworkSec-Lab"


def iso_timestamp(base_time: datetime, offset_seconds: int) -> str:
    return (base_time + timedelta(seconds=offset_seconds)).isoformat(timespec="seconds")


def linux_line(base_time: datetime, offset_seconds: int, message: str) -> str:
    return f"{iso_timestamp(base_time, offset_seconds)} {HOST} {message}"


def web_line(
    base_time: datetime,
    offset_seconds: int,
    src_ip: str,
    path: str,
    status: int,
    *,
    user: str = "-",
) -> str:
    timestamp = base_time + timedelta(seconds=offset_seconds)
    access_time = timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")
    combined = (
        f'{src_ip} - {user} [{access_time}] "GET {path} HTTP/1.1" '
        f'{status} 128 "-" "NetworkSec-Lab/1.0"'
    )
    return linux_line(base_time, offset_seconds, combined)


def build_ssh_bruteforce_lines(base_time: datetime) -> list[str]:
    return [
        linux_line(
            base_time,
            index * 6,
            f"sshd[1000]: Failed password for alice from "
            f"203.0.113.10 port {5000 + index} ssh2",
        )
        for index in range(8)
    ]


def build_password_spraying_lines(base_time: datetime) -> list[str]:
    return [
        linux_line(
            base_time,
            index * 7,
            f"sshd[1100]: Failed password for user{index} from "
            f"198.51.100.10 port {5100 + index} ssh2",
        )
        for index in range(7)
    ]


def build_success_after_failures_lines(base_time: datetime) -> list[str]:
    return [
        *[
            linux_line(
                base_time,
                index * 5,
                f"sshd[1200]: Failed password for deploy from "
                f"203.0.113.20 port {5200 + index} ssh2",
            )
            for index in range(6)
        ],
        linux_line(
            base_time,
            35,
            "sshd[1201]: Accepted password for deploy from 203.0.113.20 port 5220 ssh2",
        ),
    ]


def build_sudo_failures_lines(base_time: datetime) -> list[str]:
    return [
        linux_line(
            base_time,
            index * 10,
            "sudo[1300]: pam_unix(sudo:auth): authentication failure; "
            "logname=alice uid=1000 euid=0 tty=/dev/pts/0 ruser=alice "
            "user=alice",
        )
        for index in range(3)
    ]


def build_new_user_lines(base_time: datetime) -> list[str]:
    return [
        linux_line(
            base_time,
            0,
            "useradd[1400]: new user: name=buildbot, UID=1002, "
            "GID=1002, home=/home/buildbot, shell=/bin/bash",
        )
    ]


def build_web_scan_lines(base_time: datetime) -> list[str]:
    return [
        web_line(base_time, index, "203.0.113.30", f"/missing/{index}", 404)
        for index in range(30)
    ]


def build_sqli_lines(base_time: datetime) -> list[str]:
    return [
        web_line(
            base_time,
            0,
            "198.51.100.30",
            "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
            200,
        ),
        web_line(
            base_time,
            5,
            "198.51.100.30",
            "/item?id=1%20OR%201=1",
            200,
        ),
        web_line(
            base_time,
            10,
            "198.51.100.30",
            "/q?x=1;SELECT%20SLEEP(5)",
            200,
        ),
    ]


def build_traversal_lines(base_time: datetime) -> list[str]:
    return [
        web_line(
            base_time,
            0,
            "203.0.113.40",
            "/../../../../etc/passwd",
            404,
        ),
        web_line(
            base_time,
            5,
            "203.0.113.40",
            "/files?name=..%2f..%2f..%2fetc%2fpasswd",
            404,
        ),
        web_line(
            base_time,
            10,
            "203.0.113.40",
            "/download?f=%2e%2e%2f%2e%2e%2fwindows%2fwin.ini",
            404,
        ),
    ]


def build_benign_linux_lines(base_time: datetime) -> list[str]:
    return [
        linux_line(
            base_time,
            0,
            "sshd[1500]: Accepted publickey for alice from 203.0.113.50 port 5300 ssh2",
        ),
        linux_line(
            base_time,
            60,
            "sshd[1501]: Accepted password for bob from 198.51.100.50 port 5301 ssh2",
        ),
        linux_line(
            base_time,
            120,
            "sshd[1502]: Failed password for root from 203.0.113.51 port 5302 ssh2",
        ),
        linux_line(
            base_time,
            1200,
            "sshd[1503]: Failed password for guest from 198.51.100.51 port 5303 ssh2",
        ),
        linux_line(
            base_time,
            1260,
            "sudo[1504]: alice : TTY=pts/0 ; PWD=/home/alice ; "
            "USER=root ; COMMAND=/usr/bin/id",
        ),
        linux_line(
            base_time,
            1320,
            "sshd[1505]: Accepted password for carol from 203.0.113.52 port 5304 ssh2",
        ),
    ]


def build_benign_web_lines(base_time: datetime) -> list[str]:
    lines = []
    for index in range(50):
        status = 200 if index % 2 == 0 else 304
        lines.append(
            web_line(
                base_time,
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
        lines.append(web_line(base_time, offset, ip, path, 404))
    return sorted(lines)


def expected(rule_id: str, group_key: str) -> dict[str, str]:
    return {"rule_id": rule_id, "group_key": group_key}


def build_scenarios(base_time: datetime | None = None) -> dict[str, dict]:
    base_time = base_time or datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
    builders = {
        "ssh_bruteforce": (
            "SSH brute force",
            "Repeated failed SSH logins for one account and address.",
            "linux_auth",
            "ssh_bruteforce.log",
            [expected("LNX-001", "src_ip=203.0.113.10,user=alice")],
            build_ssh_bruteforce_lines,
        ),
        "password_spraying": (
            "SSH password spraying",
            "One failed login for each of seven accounts from one address.",
            "linux_auth",
            "password_spraying.log",
            [expected("LNX-002", "src_ip=198.51.100.10")],
            build_password_spraying_lines,
        ),
        "success_after_failures": (
            "Successful login after repeated failures",
            "An accepted SSH login follows repeated failures.",
            "linux_auth",
            "success_after_failures.log",
            [
                expected("LNX-001", "src_ip=203.0.113.20,user=deploy"),
                expected("LNX-003", "src_ip=203.0.113.20,user=deploy"),
            ],
            build_success_after_failures_lines,
        ),
        "sudo_failures": (
            "Repeated sudo failures",
            "Three sudo authentication failures by one account.",
            "linux_auth",
            "sudo_failures.log",
            [expected("LNX-004", "user=alice")],
            build_sudo_failures_lines,
        ),
        "new_user": (
            "New local user",
            "A local account is created.",
            "linux_auth",
            "new_user.log",
            [expected("LNX-005", "user=buildbot")],
            build_new_user_lines,
        ),
        "web_scan": (
            "Web scanner burst",
            "Thirty not found responses arrive within forty seconds.",
            "web_access",
            "web_scan.log",
            [expected("WEB-001", "src_ip=203.0.113.30")],
            build_web_scan_lines,
        ),
        "sqli": (
            "SQL injection requests",
            "SQL injection patterns appear in request paths.",
            "web_access",
            "sqli.log",
            [expected("WEB-002", "src_ip=198.51.100.30")],
            build_sqli_lines,
        ),
        "traversal": (
            "Directory traversal requests",
            "Traversal payloads appear in request paths.",
            "web_access",
            "traversal.log",
            [expected("WEB-003", "src_ip=203.0.113.40")],
            build_traversal_lines,
        ),
        "benign_linux": (
            "Benign Linux activity",
            "Normal logins, isolated failures, and sudo use.",
            "linux_auth",
            "benign_linux.log",
            [],
            build_benign_linux_lines,
        ),
        "benign_web": (
            "Benign web activity",
            "Normal successful requests and scattered not found responses.",
            "web_access",
            "benign_web.log",
            [],
            build_benign_web_lines,
        ),
    }
    scenarios = {}
    for scenario_id, (
        name,
        description,
        source_type,
        log_name,
        expected_alerts,
        builder,
    ) in builders.items():
        scenarios[scenario_id] = {
            "name": name,
            "description": description,
            "source_type": source_type,
            "host": HOST,
            "log": log_name,
            "expect_alerts": expected_alerts,
            "lines": builder(base_time),
        }
    return scenarios
