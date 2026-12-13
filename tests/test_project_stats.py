from io import StringIO

from django.core.management import call_command

from events.management.commands import project_stats


def _mock_counts(monkeypatch):
    monkeypatch.setattr(
        project_stats,
        "count_rules",
        lambda: {
            "folder_counts": {"linux_auth": 2, "web_access": 1},
            "total": 3,
            "techniques": {"T1110", "T1190"},
            "tactics": {"Credential Access", "Initial Access"},
            "custom": 1,
        },
    )
    monkeypatch.setattr(
        project_stats,
        "count_replay_scenarios",
        lambda: {"line_based": 4, "mixed": 5},
    )
    monkeypatch.setattr(project_stats, "count_tests", lambda: 123)
    monkeypatch.setattr(project_stats, "count_source_types", lambda: 2)
    monkeypatch.setattr(project_stats, "count_management_commands", lambda: 16)
    monkeypatch.setattr(project_stats, "count_models", lambda: 11)
    monkeypatch.setattr(project_stats, "count_migrations", lambda: 10)
    monkeypatch.setattr(project_stats, "count_python_files", lambda: 140)
    monkeypatch.setattr(project_stats, "count_python_lines", lambda: 12345)
    monkeypatch.setattr(project_stats, "count_celery_tasks", lambda: 6)


def test_project_stats_plain_table_uses_mocked_counts(monkeypatch):
    _mock_counts(monkeypatch)
    output = StringIO()

    call_command("project_stats", stdout=output)

    text = output.getvalue()
    assert "Rules: linux_auth" in text
    assert "Rules: total" in text
    assert "ATT&CK techniques" in text
    assert "Tests" in text
    assert "123" in text
    assert "Python lines in events" in text
    assert "12345" in text


def test_project_stats_markdown_and_skip_tests(monkeypatch):
    _mock_counts(monkeypatch)
    output = StringIO()

    call_command(
        "project_stats",
        markdown=True,
        skip_tests=True,
        stdout=output,
    )

    text = output.getvalue()
    assert "| Metric | Count |" in text
    assert "| Rules: total | 3 |" in text
    assert "| Tests | skipped |" in text
    assert "| Celery periodic tasks | 6 |" in text
