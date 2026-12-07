# GridWatch

## Overview

GridWatch is a SIEM I am building as a hands-on portfolio project. It collects logs from Linux servers, web servers and Windows hosts, along with events from physical infrastructure sensors, normalises them into one schema, and applies detection and correlation rules to raise alerts for investigation. Rules are mapped to ATT&CK techniques. Treating physical sensor events as a first-class log source is the main design focus.

## Scope

The project scope and exclusions are documented in [docs/scope.md](docs/scope.md). Ideas outside that scope are tracked in [docs/backlog.md](docs/backlog.md).

## Planned architecture

Log and sensor sources will send events to collection components, where events will be normalised before detection and correlation rules evaluate them. Matching events will produce alerts for investigation through cases, timelines, notes, and incident reports. A diagram will be added later.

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
   git clone <repository-url>
   cd <repository-directory>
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

For a VM-based Linux and Nginx log forwarding setup, see the [lab guide](docs/lab.md).

## Project status

Phase 0, 1 and 2 complete.

## What works today

- Authenticated batch event ingestion using per-source bearer tokens.
- Asynchronous event processing with Celery and Redis.
- Linux authentication and web access log parsing.
- Event search with filters and free-text matching.
- Configurable event retention with a management command and scheduled purge.
- A detection engine with eight YAML rules for Linux authentication and web access events.
- A replay harness with synthetic, recorded, and benign log scenarios.
- An attack results table in [docs/results.md](docs/results.md).
- Detection rule formats, validation, replay workflows, and limitations in [docs/detection.md](docs/detection.md).

## Limitations

This is an early-stage portfolio project, not a production-ready SIEM. Only Linux authentication and web access parsers are implemented; support for other source types and broader detection and investigation capabilities remains planned. The health endpoint checks database and Redis connectivity only.

- Redis is not durable, so queued events can be lost if Redis crashes.
- The ingest API uses plain HTTP in the lab. TLS is planned.
- Free-text search uses substring matching and will not scale to very large volumes.
- Fluent Bit uses the shipper's default buffering.
- Detection engine limitations are documented in [docs/detection.md](docs/detection.md#limitations).
