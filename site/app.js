const featurePages = {
  sources: {
    kicker: "Data / Event sources",
    title: "Event sources",
    summary: "GridWatch SIEM ingests and normalizes events from server, web, Windows, firewall, and physical sensor sources.",
    highlights: [
      "Linux authentication and web access logs are collected through Fluent Bit and sent to the ingest API.",
      "Windows Security and Sysmon support selected structured event types; validation is based on synthetic replay data.",
      "Firewall parsing targets UFW output. Network firewall products are not currently parsed.",
    ],
    doc: "sources.md",
    docSummary: "Collection, parser, rule, and reproduction notes for each implemented source.",
    demoHref: "dashboard.html",
    demoLabel: "Open replay analytics",
  },
  detections: {
    kicker: "Analytics / Detection rules",
    title: "Detection rules",
    summary: "Normalized events are evaluated against YAML rules that create alerts with linked event evidence.",
    highlights: [
      "The repository contains 35 rules across Linux, web, Windows, firewall, physical, and cross-domain families.",
      "Rule types include match, threshold, and ordered two-step sequence evaluation.",
      "Replay coverage reports tested scenarios; it does not claim complete detection coverage.",
    ],
    doc: "detection.md",
    docSummary: "Rule behavior, validation, replay workflows, limitations, and ATT&CK coverage.",
    demoHref: "dashboard.html#rule-coverage",
    demoLabel: "Open rule analytics",
  },
  physical: {
    kicker: "Physical security / Sensors",
    title: "Physical monitoring",
    summary: "The sensor pipeline is designed to report cable disturbance, device health, and tamper signals for investigation.",
    highlights: [
      "Registered devices send authenticated messages with heartbeat, boot, sequence, and sensor reading data.",
      "The simulator covers tamper, silence, replay, sequence gaps, clock drift, and baseline scenarios.",
      "The node detects and reports disturbance; it does not prevent theft. Hardware is not tested, and leakage sensing and LoRa are planned, not built.",
    ],
    doc: "sensors.md",
    docSummary: "Sensor API format, device registry, silence detection, simulator, and current hardware status.",
    demoHref: "https://github.com/LeahMachaka/gridwatch-siem/blob/main/docs/demo.md",
    demoLabel: "Open the sensor demo script",
  },
  investigation: {
    kicker: "Operations / Investigation",
    title: "Alerts and cases",
    summary: "The application documents a role-based workflow for triaging alerts and preserving case evidence.",
    highlights: [
      "Analysts can assign alerts, update status with resolution notes, and promote alerts into cases.",
      "Cases retain append-only notes, activity history, linked alerts, and chronological evidence timelines.",
      "Audit logging and PDF report export are documented; the static site does not expose live investigation records.",
    ],
    doc: "workflow.md",
    docSummary: "Roles, alert lifecycle, case management, audit logging, notifications, and incident reports.",
    demoHref: null,
    demoLabel: "",
  },
  replays: {
    kicker: "Evidence / Replay results",
    title: "Replay evidence",
    summary: "The dashboard uses the generated replay report and repository rules to present reproducible synthetic results.",
    highlights: [
      "Replay scenarios exercise Windows Security, Sysmon, and UFW firewall paths using synthetic data.",
      "Reported detection times come from replay runs, not live monitoring.",
      "The public snapshot omits raw event records, user data, and device credentials.",
    ],
    doc: "results.md",
    docSummary: "Generated replay outcomes and the separately reported lab baseline.",
    demoHref: "dashboard.html#replays",
    demoLabel: "Open replay scenarios",
  },
};

const themeToggle = document.querySelector("#theme-toggle");
let storedTheme = "light";
try {
  storedTheme = localStorage.getItem("gridwatch-theme") || "light";
} catch (error) {
  console.warn("Unable to read the saved theme preference.", error);
}

function setTheme(theme, persist = false) {
  const selectedTheme = theme === "dark" ? "dark" : "light";
  document.documentElement.dataset.theme = selectedTheme;
  if (themeToggle) {
    const nextTheme = selectedTheme === "dark" ? "light" : "dark";
    themeToggle.textContent = `Use ${nextTheme} theme`;
    themeToggle.setAttribute("aria-pressed", String(selectedTheme === "dark"));
  }
  if (persist) {
    try {
      localStorage.setItem("gridwatch-theme", selectedTheme);
    } catch (error) {
      console.warn("Unable to save the theme preference.", error);
    }
  }
}

setTheme(storedTheme);
themeToggle?.addEventListener("click", () => {
  const nextTheme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  setTheme(nextTheme, true);
});

function initializeNavigation() {
  const currentUrl = new URL(window.location.href);
  const isLandingPage = document.body.dataset.page === "home";
  const isFeaturePage = currentUrl.pathname.endsWith("/feature.html")
    && currentUrl.searchParams.has("feature");

  document.querySelectorAll(".nav-group[data-nav-group]").forEach((group) => {
    const links = [...group.querySelectorAll("a")];
    const currentLink = links.find((link) => {
      const target = new URL(link.href);
      return target.pathname === currentUrl.pathname
        && ((target.search && target.search === currentUrl.search)
          || (target.hash && target.hash === currentUrl.hash));
    });

    group.open = isLandingPage
      || (group.dataset.navGroup === "features" && isFeaturePage)
      || Boolean(currentLink);
    if (currentLink) {
      currentLink.classList.add("is-current");
      currentLink.setAttribute("aria-current", "page");
    }
  });
}

initializeNavigation();

function renderFeaturePage() {
  const page = document.querySelector("#feature-title");
  if (!page) {
    return;
  }

  const feature = featurePages[new URLSearchParams(window.location.search).get("feature")];
  const kicker = document.querySelector("#feature-kicker");
  const summary = document.querySelector("#feature-summary");
  const highlights = document.querySelector("#feature-highlights");
  const docTitle = document.querySelector("#feature-doc-title");
  const docSummary = document.querySelector("#feature-doc-summary");
  const docLink = document.querySelector("#feature-doc-link");
  const demoLink = document.querySelector("#feature-demo-link");

  if (!feature) {
    kicker.textContent = "PROJECT FEATURE";
    page.textContent = "Feature not found";
    summary.textContent = "Choose a feature from the sidebar or return to the content hub.";
    highlights.replaceChildren();
    demoLink.hidden = true;
    return;
  }

  document.title = `GridWatch SIEM | ${feature.title}`;
  kicker.textContent = feature.kicker;
  page.textContent = feature.title;
  summary.textContent = feature.summary;
  highlights.replaceChildren();
  feature.highlights.forEach((text) => {
    const item = document.createElement("li");
    item.textContent = text;
    highlights.append(item);
  });
  docTitle.textContent = `${feature.title} documentation`;
  docSummary.textContent = feature.docSummary;
  docLink.href = `https://github.com/LeahMachaka/gridwatch-siem/blob/main/docs/${feature.doc}`;
  docLink.textContent = `Open ${feature.doc}`;
  demoLink.hidden = !feature.demoHref;
  if (feature.demoHref) {
    demoLink.href = feature.demoHref;
    demoLink.textContent = feature.demoLabel;
  }
}

renderFeaturePage();

function setMetric(name, value) {
  document.querySelectorAll(`[data-metric="${name}"]`).forEach((element) => {
    element.textContent = Number(value).toLocaleString();
  });
}

function renderBars(container, entries, formatter = (value) => value.toLocaleString()) {
  container.replaceChildren();
  if (!entries.length) {
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = "No reported values.";
    container.append(empty);
    return;
  }

  const maximum = Math.max(...entries.map(([, value]) => value), 1);
  entries.forEach(([label, value]) => {
    const row = document.createElement("div");
    row.className = "bar-row";

    const name = document.createElement("span");
    name.className = "bar-label";
    name.textContent = label.replaceAll("_", " ");

    const track = document.createElement("span");
    track.className = "bar-track";
    const bar = document.createElement("span");
    bar.className = "bar-fill";
    bar.style.width = `${Math.max(value > 0 ? 2 : 0, (value / maximum) * 100)}%`;
    track.append(bar);

    const amount = document.createElement("span");
    amount.className = "bar-value";
    amount.textContent = formatter(value);

    row.append(name, track, amount);
    container.append(row);
  });
}

function renderScenarioTable(scenarios) {
  const search = document.querySelector("#scenario-search").value.trim().toLowerCase();
  const source = document.querySelector("#source-filter").value;
  const result = document.querySelector("#result-filter").value;
  const filtered = scenarios.filter((scenario) => {
    const passed = !scenario.failed && scenario.detected;
    return (
      scenario.scenario.toLowerCase().includes(search)
      && (source === "all" || scenario.source_types.includes(source))
      && (result === "all" || (result === "passed") === passed)
    );
  });
  const body = document.querySelector("#scenario-rows");
  body.replaceChildren();
  document.querySelector("#scenario-count").textContent =
    `${filtered.length} of ${scenarios.length}`;

  if (!filtered.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.className = "empty-state";
    cell.colSpan = 6;
    cell.textContent = "No scenarios match these filters.";
    row.append(cell);
    body.append(row);
    return;
  }

  filtered.forEach((scenario) => {
    const row = document.createElement("tr");
    const passed = !scenario.failed && scenario.detected;
    const values = [
      scenario.scenario,
      scenario.source_types.join(", "),
      scenario.expected_rules.length ? scenario.expected_rules.join(", ") : "No alert expected",
      scenario.events_posted == null ? "Not reported" : scenario.events_posted.toLocaleString(),
      scenario.time_to_detect == null ? "Not reported" : `${Number(scenario.time_to_detect).toFixed(3)} s`,
    ];
    values.forEach((value) => {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    });
    const resultCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = passed ? "result-badge result-passed" : "result-badge result-failed";
    badge.textContent = passed ? "Passed" : "Review";
    resultCell.append(badge);
    row.append(resultCell);
    body.append(row);
  });
}

function populateSourceFilter(scenarios) {
  const select = document.querySelector("#source-filter");
  [...new Set(scenarios.flatMap((scenario) => scenario.source_types))]
    .sort()
    .forEach((source) => {
      const option = document.createElement("option");
      option.value = source;
      option.textContent = source.replaceAll("_", " ");
      select.append(option);
    });
}

async function loadOverview() {
  const status = document.querySelector("#snapshot-status");
  try {
    const response = await fetch("data/overview.json");
    if (!response.ok) {
      throw new Error(`Snapshot request failed with HTTP ${response.status}.`);
    }
    const overview = await response.json();
    const scenarios = overview.replay.scenarios;

    setMetric("rules", overview.rules.total);
    setMetric("physical-rules", overview.rules.physical);
    setMetric("cross-domain-rules", overview.rules.cross_domain);
    setMetric("scenarios", overview.replay.scenario_count);
    setMetric("passed", overview.replay.passed_count);
    setMetric("events", overview.replay.events_posted);

    const generatedAt = document.querySelector("#generated-at");
    if (generatedAt && overview.generated_at) {
      const date = new Date(overview.generated_at);
      generatedAt.textContent = Number.isNaN(date.getTime())
        ? overview.generated_at
        : `${date.toLocaleDateString()} ${date.toLocaleTimeString()}`;
    }

    const sourceChart = document.querySelector("#source-chart");
    if (sourceChart) {
      renderBars(sourceChart, Object.entries(overview.replay.source_counts));
    }
    const familyChart = document.querySelector("#family-chart");
    if (familyChart) {
      renderBars(familyChart, Object.entries(overview.rules.families));
    }
    const severityChart = document.querySelector("#severity-chart");
    if (severityChart) {
      renderBars(severityChart, Object.entries(overview.rules.severities));
    }
    const timingChart = document.querySelector("#timing-chart");
    if (timingChart) {
      const timings = scenarios
        .filter((scenario) => scenario.time_to_detect != null)
        .map((scenario) => [scenario.scenario, Number(scenario.time_to_detect)]);
      renderBars(timingChart, timings, (value) => `${value.toFixed(3)} s`);
    }

    if (document.querySelector("#scenario-rows")) {
      populateSourceFilter(scenarios);
      renderScenarioTable(scenarios);
      ["#scenario-search", "#source-filter", "#result-filter"].forEach((selector) => {
        document.querySelector(selector).addEventListener("input", () => {
          renderScenarioTable(scenarios);
        });
      });
    }

    status.textContent = "Snapshot loaded from the generated synthetic replay report.";
  } catch (error) {
    status.textContent = "Snapshot data is unavailable. Rebuild the Pages site and try again.";
    console.error(error);
  }
}

loadOverview();
