import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from events.management.commands import replay_suite


def _patch_replay(monkeypatch, output="", error=None):
    def handle(self, *args, **options):
        options["stdout"].write(output)
        if error is not None:
            raise error

    monkeypatch.setattr(replay_suite.replay_live.Command, "handle", handle)
    monkeypatch.setattr(
        replay_suite.replay_live,
        "_delete_replay_data",
        lambda created_at=None: (0, 0, 0),
    )


@pytest.mark.django_db
def test_table_rendering_with_mocked_replay_live(monkeypatch, tmp_path):
    token = "test-token-that-must-not-be-output"
    _patch_replay(
        monkeypatch,
        output=(
            f"{token}\n"
            "WIN-001 | host_or_device=WIN-LAB01,user=labuser "
            "| yes | 0.125\n"
            "Events posted: 8\n"
        ),
    )
    markdown_path = tmp_path / "suite.md"
    json_path = tmp_path / "suite.json"

    call_command(
        "replay_suite",
        scenarios="win_bruteforce",
        wait=0,
        out=str(markdown_path),
        json_out=str(json_path),
    )

    markdown = markdown_path.read_text(encoding="utf-8")
    assert "| Scenario | Source types | Expected rule(s)" in markdown
    assert "| win_bruteforce | windows_security | WIN-001 | Y | 0.125" in (
        markdown
    )
    assert "| 8 | Synthetic replay completed. |" in markdown
    assert token not in markdown
    assert token not in json_path.read_text(encoding="utf-8")


@pytest.mark.django_db
def test_failure_exit_code_still_writes_files(monkeypatch, tmp_path):
    _patch_replay(
        monkeypatch,
        error=CommandError("Replay failed"),
    )
    markdown_path = tmp_path / "suite.md"
    json_path = tmp_path / "suite.json"

    with pytest.raises(CommandError, match="One or more replay scenarios failed"):
        call_command(
            "replay_suite",
            scenarios="win_benign",
            wait=0,
            out=str(markdown_path),
            json_out=str(json_path),
        )

    assert markdown_path.is_file()
    assert json_path.is_file()
    assert '"failed": true' in json_path.read_text(encoding="utf-8")


@pytest.mark.django_db
def test_no_token_appears_in_output(monkeypatch, tmp_path):
    token = "secret-token-value"
    _patch_replay(monkeypatch, output=f"Replay output leaked {token}\n")
    markdown_path = tmp_path / "suite.md"
    json_path = tmp_path / "suite.json"

    call_command(
        "replay_suite",
        scenarios="win_benign",
        wait=0,
        out=str(markdown_path),
        json_out=str(json_path),
    )

    assert token not in markdown_path.read_text(encoding="utf-8")
    assert token not in json_path.read_text(encoding="utf-8")
