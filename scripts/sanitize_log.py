import argparse
import ipaddress
import re
from pathlib import Path

IPV4_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
EMAIL_PATTERN = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
SYSLOG_HOST_PATTERN = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}T\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<host>[A-Za-z0-9][A-Za-z0-9._-]{0,254})\s+"
)


def documentation_addresses():
    for last_octet in range(50, 255):
        yield f"203.0.113.{last_octet}"
    for last_octet in range(1, 255):
        yield f"198.51.100.{last_octet}"


def sanitize_lines(lines: list[str], grep: re.Pattern[str] | None):
    selected = [
        line for line in lines if grep is None or grep.search(line) is not None
    ]
    address_pool = iter(documentation_addresses())
    mapping: dict[str, str] = {}
    warnings = []
    output = []

    for line_number, line in enumerate(selected, start=1):
        if EMAIL_PATTERN.search(line):
            warnings.append(
                f"Warning: output line {line_number} contains an email address."
            )
        host_match = SYSLOG_HOST_PATTERN.match(line)
        if host_match is not None and host_match["host"] != "NetworkSec-Lab":
            warnings.append(
                f"Warning: output line {line_number} contains hostname "
                f"{host_match['host']}."
            )

        def replace_address(match: re.Match[str]) -> str:
            address = match.group()
            try:
                ipaddress.IPv4Address(address)
            except ipaddress.AddressValueError:
                return address
            if address not in mapping:
                try:
                    mapping[address] = next(address_pool)
                except StopIteration as exc:
                    raise ValueError(
                        "The log contains more distinct IPv4 addresses than "
                        "available documentation addresses."
                    ) from exc
            return mapping[address]

        output.append(IPV4_PATTERN.sub(replace_address, line))
    return output, mapping, warnings


def main() -> None:
    argument_parser = argparse.ArgumentParser(
        description="Replace IPv4 addresses with documentation addresses."
    )
    argument_parser.add_argument("input", type=Path)
    argument_parser.add_argument("output", type=Path)
    argument_parser.add_argument(
        "--grep",
        help="Keep only lines matching this regular expression.",
    )
    arguments = argument_parser.parse_args()
    try:
        lines = arguments.input.read_text(encoding="utf-8").splitlines()
        grep = re.compile(arguments.grep) if arguments.grep else None
        output, mapping, warnings = sanitize_lines(lines, grep)
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text("\n".join(output) + "\n", encoding="utf-8")
    except (OSError, UnicodeError, re.error, ValueError) as exc:
        argument_parser.error(str(exc))

    for original, replacement in mapping.items():
        print(f"{original} -> {replacement}")
    for warning in warnings:
        print(warning)


if __name__ == "__main__":
    main()
