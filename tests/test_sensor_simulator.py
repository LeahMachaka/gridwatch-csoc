import json

import pytest

from events.sensors import validate_sensor_payload
from scripts.sensor_simulator import SCENARIOS, main


@pytest.fixture
def token_file(tmp_path):
    tokens = [
        {"device_id": "sim-node-01", "token": "secret-token-one"},
        {"device_id": "sim-node-02", "token": "secret-token-two"},
    ]
    path = tmp_path / "sim_tokens.json"
    path.write_text(json.dumps(tokens), encoding="utf-8")
    return path, tokens


def _dry_run(token_file, capsys, scenario, devices=None):
    path, _ = token_file
    arguments = [
        "--tokens",
        str(path),
        "--scenario",
        scenario,
        "--dry-run",
    ]
    if devices is not None:
        arguments.extend(["--devices", devices])
    assert main(arguments) == 0
    output = capsys.readouterr().out
    payloads = [
        json.loads(line.removeprefix("DRY-RUN "))
        for line in output.splitlines()
        if line.startswith("DRY-RUN ")
    ]
    return payloads, output


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_dry_run_payloads_validate_for_each_scenario(
    token_file,
    capsys,
    scenario,
):
    payloads, output = _dry_run(token_file, capsys, scenario)

    assert payloads
    assert all(validate_sensor_payload(payload) for payload in payloads)
    assert "secret-token-one" not in output
    assert "secret-token-two" not in output


def test_sequence_increments_per_device(token_file, capsys):
    payloads, _ = _dry_run(
        token_file,
        capsys,
        "tamper",
        devices="sim-node-01,sim-node-02",
    )

    for device_id in ("sim-node-01", "sim-node-02"):
        sequences = [
            payload["seq"]
            for payload in payloads
            if payload["device_id"] == device_id
        ]
        assert sequences == list(range(len(sequences)))


def test_replay_resends_an_earlier_sequence_unchanged(token_file, capsys):
    payloads, _ = _dry_run(token_file, capsys, "replay")
    first_device_payloads = [
        payload for payload in payloads if payload["device_id"] == "sim-node-01"
    ]
    sequences = [payload["seq"] for payload in first_device_payloads]

    assert sequences[-1] == sequences[0]
    assert first_device_payloads[-1] == first_device_payloads[0]


def test_gap_scenario_skips_three_sequence_numbers_three_times(
    token_file,
    capsys,
):
    payloads, _ = _dry_run(token_file, capsys, "gap")
    sequences = [
        payload["seq"]
        for payload in payloads
        if payload["device_id"] == "sim-node-01"
    ]
    gaps = [
        current - previous
        for previous, current in zip(sequences, sequences[1:])
        if current - previous > 1
    ]

    assert gaps == [4, 4, 4]


def test_dry_run_never_prints_tokens(token_file, capsys):
    _, tokens = token_file
    _, output = _dry_run(token_file, capsys, "normal")

    assert all(entry["token"] not in output for entry in tokens)


def test_dry_run_does_not_make_http_requests(monkeypatch, token_file, capsys):
    def fail_if_called(*args, **kwargs):
        raise AssertionError("Dry-run attempted to send a request.")

    monkeypatch.setattr("scripts.sensor_simulator.requests.post", fail_if_called)

    payloads, _ = _dry_run(token_file, capsys, "normal")

    assert payloads


def test_missing_token_file_explains_device_provisioning(tmp_path, capsys):
    missing_path = tmp_path / "missing_tokens.json"

    with pytest.raises(SystemExit) as error:
        main(["--tokens", str(missing_path)])

    assert error.value.code == 2
    diagnostic = capsys.readouterr().err
    assert "create_device" in diagnostic
    assert "--token-file captures/sim_tokens.json" in diagnostic
    assert "must stay untracked" in diagnostic
