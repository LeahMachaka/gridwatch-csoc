import json

from scripts.build_github_pages import (
    REPLAY_RESULTS,
    ROOT,
    build_site,
)


def test_pages_snapshot_uses_repository_rules_and_replay_data(tmp_path):
    output_dir = tmp_path / "published"

    overview = build_site(output_dir)
    replay_source = json.loads(REPLAY_RESULTS.read_text(encoding="utf-8"))
    published = json.loads(
        (output_dir / "data" / "overview.json").read_text(encoding="utf-8")
    )

    assert overview == published
    assert overview["rules"]["total"] == len(
        list((ROOT / "rules").rglob("*.yml"))
    )
    assert overview["replay"]["scenario_count"] == len(
        replay_source["scenarios"]
    )
    assert all(
        "raw" not in scenario
        for scenario in overview["replay"]["scenarios"]
    )
    assert (output_dir / ".nojekyll").exists()


def test_feature_navigation_routes_exist_in_built_site(tmp_path):
    output_dir = tmp_path / "published"

    build_site(output_dir)

    assert (output_dir / "feature.html").exists()
    for page_name in ("index.html", "dashboard.html", "feature.html"):
        page = (output_dir / page_name).read_text(encoding="utf-8")
        assert "Demonstrations" in page
        assert "Project features" in page
        for feature in (
            "sources",
            "detections",
            "physical",
            "investigation",
            "replays",
        ):
            assert f"feature.html?feature={feature}" in page


def test_landing_page_contains_summary_analytics_and_detail_link(tmp_path):
    output_dir = tmp_path / "published"

    build_site(output_dir)
    landing = (output_dir / "index.html").read_text(encoding="utf-8")
    dashboard = (output_dir / "dashboard.html").read_text(encoding="utf-8")

    assert 'id="family-chart"' in landing
    assert 'id="source-chart"' in landing
    assert 'href="dashboard.html#replays"' in landing
    assert 'href="./#rule-analytics"' in landing
    assert 'href="./#replay-analytics"' in landing
    assert 'id="replays"' in dashboard
    assert 'id="rule-coverage"' in dashboard


def test_landing_navigation_stays_expanded_in_requested_order(tmp_path):
    output_dir = tmp_path / "published"

    build_site(output_dir)
    landing = (output_dir / "index.html").read_text(encoding="utf-8")

    features_index = landing.index('data-nav-group="features"')
    demonstrations_index = landing.index('data-nav-group="demonstrations"')
    assert features_index < demonstrations_index
    assert 'data-nav-group="features" open' in landing
    assert 'data-nav-group="demonstrations" open' in landing
    assert "Phases 0 to 6 complete" not in landing
    assert "GridWatch SIEM" in landing


def test_project_portfolio_page_is_built_and_linked_from_every_page(tmp_path):
    output_dir = tmp_path / "published"

    build_site(output_dir)

    project = (output_dir / "project.html").read_text(encoding="utf-8")
    assert "A security signal, followed end to end" in project
    assert "GridWatch SIEM: from telemetry to investigation" in project
    assert "What this project demonstrates" in project
    assert "not tested on hardware" in project
    assert "This GitHub Pages site is a static portfolio view" in project

    for page_name in ("index.html", "dashboard.html", "feature.html", "project.html"):
        page = (output_dir / page_name).read_text(encoding="utf-8")
        assert 'href="project.html"' in page
