from events.management.commands import replay_suite


def test_markers_replacement_leaves_other_text_untouched():
    text = (
        "prefix\n"
        "<!-- replay-suite:start -->\n"
        "old table\n"
        "<!-- replay-suite:end -->\n"
        "suffix\n"
    )

    updated = replay_suite._update_results_content(text, "new table")

    assert updated == (
        "prefix\n"
        "<!-- replay-suite:start -->\n"
        "new table\n"
        "<!-- replay-suite:end -->\n"
        "suffix\n"
    )


def test_missing_markers_appends_generated_section():
    text = "existing text\n"

    updated = replay_suite._update_results_content(text, "generated table")

    assert updated.startswith(text)
    assert "## Windows and firewall results (generated)" in updated
    assert "`python manage.py replay_suite --update-docs`" in updated
    assert "<!-- replay-suite:start -->\ngenerated table" in updated
    assert updated.endswith("<!-- replay-suite:end -->\n")
