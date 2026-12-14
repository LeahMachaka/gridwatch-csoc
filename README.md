# GridWatch

## Overview

GridWatch is a SIEM I am building as a hands-on portfolio project. It collects logs from Linux servers, web servers and Windows hosts, along with events from physical infrastructure sensors, normalises them into one schema, and applies detection and correlation rules to raise alerts for investigation. Rules are mapped to ATT&CK techniques. Treating physical sensor events as a first-class log source is the main design focus.

## Scope

The project scope and exclusions are documented in [docs/scope.md](docs/scope.md). Ideas outside that scope are tracked in [docs/backlog.md](docs/backlog.md).

## Architecture

Log sources send events to collection components, where events are normalised before detection and correlation rules evaluate them. Matching events produce alerts for investigation through triage, cases, timelines, notes, and incident reports.

## Tech stack

- Python 3.12 and Django 5.2
- PostgreSQL 16
- Redis 7 and Celery
- Fluent Bit
- Docker Compose
- pytest and Ruff

## Quick start

1. Clone this repository and change into its directory:

   ```sh
   git clone https://github.com/LeahMachaka/gridwatch-csoc.git
   cd gridwatch-csoc
   ```

2. Copy the example environment file:

   ```sh
   cp .env.example .env
   ```

3. Build and start the services:

   ```sh
   docker compose up --build
   ```

4. Open [http://localhost:8000/health/](http://localhost:8000/health/) to check service health.

For a guided five-minute walkthrough, see the [demo script](docs/demo.md).

The GitHub Pages portfolio is a static, synthetic-data showcase. The workflow in [`.github/workflows/pages.yml`](.github/workflows/pages.yml) builds and deploys it to [https://leahmachaka.github.io/gridwatch-csoc/](https://leahmachaka.github.io/gridwatch-csoc/) when GitHub Pages Actions deployment is enabled for this repository.

For a VM-based Linux and Nginx log forwarding setup, see the [lab guide](docs/lab.md).

## Project status

Phase 0 to 6 complete

## What works today

- Authenticated batch event ingestion using per-source bearer tokens.
- Asynchronous event processing with Celery and Redis.
- Linux authentication and web access log parsing.
- A device registry and authenticated HTTP sensor API for physical telemetry.
- Sensor heartbeat monitoring with scheduled silence detection.
- Seven physical sensor rules and one cross-domain tamper and login rule.
- A sensor simulator with normal, tamper, silence, replay, gap, drift, and baseline scenarios.
- Event search with filters and free-text matching.
- Configurable event retention with a management command and scheduled purge.
- A detection engine with 35 YAML rules for Linux authentication, web access, physical sensor events, and cross-domain correlation.
- Windows Security and Sysmon structured event collection, parser support, and rules.
- UFW firewall parsing and port scan or blocked traffic rules.
- A live replay command for measuring detections and time to detect.
- A coverage page and Navigator layer export.
- A replay harness with synthetic, recorded, and benign log scenarios.
- Role-based access for viewers, analysts, and admins.
- Alert triage with assignment, status transitions, and resolution notes.
- Case management with linked alerts, append-only notes, activity logs, and evidence timelines.
- An application-level append-only audit log for authentication and investigation actions.
- Email and signed webhook alert notifications.
- PDF incident report exports with evidence and rule recommendations.
- A dashboard with alert, case, event, and source summaries.
- An attack results table in [docs/results.md](docs/results.md).
- Physical monitoring design, sensor payloads, device checks, rules, simulator, and limitations in [docs/sensors.md](docs/sensors.md).
- Detection rule formats, validation, replay workflows, and limitations in [docs/detection.md](docs/detection.md).
- Log source collection, parser, rule, and reproduction notes in [docs/sources.md](docs/sources.md).
- Role permissions and investigation workflows in [docs/workflow.md](docs/workflow.md).

## Log sources

- Linux authentication
- Web access
- Windows Security
- Sysmon
- Firewall
- Physical sensor

See [docs/sources.md](docs/sources.md) for collection, parser, rule, and
reproduction notes.

## Physical infrastructure monitoring

The device registry links each sensor to its source, configured baselines,
heartbeat interval, site, location, and gateway host. Nodes report JSON over
HTTP to the sensor API. A scheduled health check detects devices that stop
reporting. Seven physical rules cover silence, tamper, repeated tamper,
out-of-range readings, replay, sequence gaps, and clock drift. The cross-domain
rule correlates a sensor tamper with a successful login on the registered
gateway host. See [docs/sensors.md](docs/sensors.md) for the message format and
the end-to-end design.

Sensor data is simulated until the prototype node is connected to the API.
These screenshot locations are reserved for captures from the application:

![Device registry screenshot](docs/img/device-registry.png)

![Sensor device detail screenshot](docs/img/sensor-device-detail.png)

![Physical alert screenshot](docs/img/physical-alert.png)

![Coverage page screenshot](docs/img/coverage-page.png)

The screenshot files are not present in this checkout.

## Screenshots and sample report

The sample report at `docs/sample_incident_report.pdf` is pending and is not included in this checkout.

## Limitations

This is an early-stage project, not a production-ready SIEM. Linux authentication, web access, and sensor parsers are implemented. Windows and firewall support is validated on synthetic data only, not on live Windows or firewall sources. The health endpoint checks database and Redis connectivity only. See [docs/workflow.md](docs/workflow.md#limitations) for workflow and security limitations, and [docs/sensors.md](docs/sensors.md#limitations) for physical monitoring limitations.

- Redis is not durable, so queued events can be lost if Redis crashes.
- The ingest API uses plain HTTP in the lab.
- Free-text search uses substring matching and will not scale to very large volumes.
- Fluent Bit uses the shipper's default buffering.
- Detection engine limitations are documented in [docs/detection.md](docs/detection.md#limitations).
