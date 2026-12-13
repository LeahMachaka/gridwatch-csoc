# Architecture

## System overview

```mermaid
flowchart LR
    subgraph Sources["Sources"]
        Linux["Linux authentication"]
        Web["Web access"]
        Windows["Windows Security"]
        Sysmon["Sysmon"]
        Firewall["Firewall"]
        Sensor["Physical sensor"]
    end

    Shippers["Shippers"]
    API["Ingest API"]
    Queue["Queue"]
    Workers["Workers"]
    Parsers["Parsers"]
    Database[("PostgreSQL")]
    Engine["Detection engine"]
    Alerts["Alerts"]
    Cases["Cases"]
    Reports["Reports"]
    Notifications["Notifications"]
    UI["Web UI"]

    Linux --> Shippers
    Web --> Shippers
    Windows --> Shippers
    Sysmon --> Shippers
    Firewall --> Shippers
    Sensor --> API
    Shippers --> API
    API --> Queue
    Queue --> Workers
    Workers --> Parsers
    Parsers --> Database
    Parsers --> Engine
    Engine --> Alerts
    Alerts --> Cases
    Cases --> Reports
    Alerts --> Notifications
    UI --> Database
    UI --> Alerts
    UI --> Cases
```

The ingest API accepts authenticated source records. The queue carries records
to workers. Workers normalize records with parsers, store normalized events,
and pass them to the detection engine. Alerts feed investigation, case
management, reports, notifications, and the web interface.

## One event from log line to report

```mermaid
flowchart LR
    LogLine["A log line"] --> Shipper["Shipper"]
    Shipper --> API["Ingest API"]
    API --> Queue["Queue"]
    Queue --> Worker["Worker"]
    Worker --> Parser["Parser"]
    Parser --> Normalized["Normalized event"]
    Normalized --> Database[("PostgreSQL")]
    Normalized --> Engine["Detection engine"]
    Engine --> Alert["Alert"]
    Alert --> Case["Case"]
    Case --> Export["Report export"]
```

The event keeps an `event_time` from the source record when available. The
worker stores the normalized event and evaluates it. A report is exported from
a case and includes the linked alert details and evidence available at export
time.

## Detection engine internals

```mermaid
flowchart TD
    Event["Event with event_time"] --> Engine["Detection engine"]
    Engine --> Match["Match rule"]
    Engine --> Threshold["Threshold rule"]
    Engine --> Sequence["Sequence rule"]
    Threshold --> WindowState["Window state in Redis"]
    Sequence --> WindowState
    WindowState --> Detection["Detection"]
    Match --> Detection
    Detection --> Suppression["Suppression check"]
    Suppression --> Lock["PostgreSQL advisory lock"]
    Lock --> Persist["Create or update alert"]
    EventTime["Event time"] --> Threshold
    EventTime --> Sequence
```

Match rules evaluate one event. Threshold and sequence rules use event time for
their windows and Redis for window state. Suppression compares the rule ID and
group key. Alert persistence takes a PostgreSQL transaction-level advisory lock
before creating or updating the alert.

## Physical and cross-domain flow

```mermaid
flowchart LR
    Registry["Device registry"] --> SensorAPI["Sensor API"]
    SensorAPI --> Auth["Authenticate source"]
    SensorAPI --> DeviceCheck["Check active device"]
    SensorAPI --> Payload["Validate payload"]
    SensorAPI --> Sequence["Check boot and sequence"]
    SensorAPI --> Clock["Check clock drift"]
    Auth --> EventPipeline["Event pipeline"]
    DeviceCheck --> EventPipeline
    Payload --> EventPipeline
    Sequence --> EventPipeline
    Clock --> EventPipeline
    Registry --> GatewayHost["Registered gateway_host"]
    GatewayHost --> CrossDomain["Cross-domain rule"]
    EventPipeline --> CrossDomain
    Silence["Scheduled silence check"] --> EventPipeline
    Registry --> Silence
```

The registry links a sensor source to a device and stores its gateway host,
optional gateway IP, heartbeat interval, and reading baselines. The sensor API
checks source authentication, active device membership, payload shape, device
ID, sequence state, and clock drift. A scheduled silence check compares the
current time with the stored last-seen time. Cross-domain rules compare the
registered gateway value with event fields.

## Design decisions

- **One pipeline:** source records enter the same queue, worker, parser,
  database, and detection path. This keeps normalization and detection
  consistent across source types.
- **Event time:** threshold and sequence windows use the event occurrence time,
  not the worker wall clock. This preserves ordering for delayed and replayed
  records.
- **Detection as code:** enabled YAML rules define match, threshold, and
  sequence behavior. Rule validation and replay tests are the quality gate.
- **Append-only audit:** audit records are application-level append-only
  entries. The database administrator can still alter or remove rows.
- **Signed webhooks:** webhook requests can carry an HMAC-SHA256 signature over
  the exact JSON body bytes.
- **Tokens hashed:** source and device credentials are stored as hashes rather
  than plain values.
- **Rule tests as the quality gate:** every enabled rule must be covered by a
  replay scenario, and scenario tests compare the exact alert pair set.
