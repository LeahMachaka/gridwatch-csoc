# Detection

GridWatch evaluates normalized events against enabled YAML rules. A detection is grouped by its rule ID and group key, then persisted as an alert with linked event evidence.

## Rule types

### Match

A `match` rule creates a detection when one event satisfies its conditions. This example is the account-creation rule:

```yaml
id: LNX-005
type: match
match:
  action: user_created
group_by: user
```

### Threshold

A `threshold` rule counts matching events in a time window. This example groups failed SSH logins by both source address and account:

```yaml
id: LNX-001
type: threshold
match:
  action: login_failed
group_by:
  - src_ip
  - user
threshold:
  count: 5
  window: 5m
```

### Sequence

A `sequence` rule looks for a first step and then a second step for the same group within a time window. The first step can require a count. This example detects a successful login after five failures:

```yaml
id: LNX-003
type: sequence
group_by:
  - src_ip
  - user
window: 10m
steps:
  - name: failures
    count: 5
    match:
      action: login_failed
  - name: success
    match:
      action: login_success
```

For cross-source sequences, each step can specify its own `source_types` and
`group_by`. The rule-level `source_types` must include every step source type.
When using per-step grouping, every step must define the same number of
grouping paths, and `group_names` labels each corresponding value. The
following correlates a sensor tamper with a login on the sensor's gateway:

```yaml
id: XDM-001
type: sequence
source_types:
  - sensor
  - linux_auth
group_names:
  - gateway
window: 10m
steps:
  - name: tamper
    count: 1
    source_types:
      - sensor
    group_by: extra.gateway_host
    match:
      action: tamper
  - name: gateway-login
    source_types:
      - linux_auth
    group_by: host_or_device
    match:
      action: login_success
```

In this example, `extra.gateway_host` and `host_or_device` are compared under
the shared label `gateway`, producing an alert group key such as
`gateway=gw-a`. Missing grouping values skip that step. Step source filters
are applied independently.

`XDM-002` correlates at least fifteen blocked firewall events with a later
device silence event using the gateway IP:

```yaml
id: XDM-002
type: sequence
source_types:
  - firewall
  - sensor
group_names:
  - gateway_ip
window: 10m
steps:
  - name: scan
    count: 15
    source_types:
      - firewall
    group_by:
      - dst_ip
    match:
      action: blocked
  - name: silent
    source_types:
      - sensor
    group_by:
      - extra.gateway_ip
    match:
      action: heartbeat_missed
```

The device gateway IP comes from its registry record. It is included in sensor
event metadata and in the health check event only when configured.

## Match operators

Conditions in a `match` mapping are combined with AND: every condition must match the event.

| Operator | Meaning |
|---|---|
| Scalar value | Exact equality |
| `in` | The event value is in the supplied list |
| `not` | The event value is not equal to the supplied value |
| `contains` | A string or collection contains the supplied value |
| `icontains` | A string contains the supplied text, ignoring case |
| `regex` | A regular expression matches the event text |
| `iregex` | A case-insensitive regular expression matches the event text |
| `gte` | The event value is greater than or equal to the supplied value |
| `lte` | The event value is less than or equal to the supplied value |
| `exists` | The field is present and non-null, or absent/null when set to `false` |

Fields can use dotted paths into event data, such as `extra.status` or `extra.path`. A missing field does not match other operators, including `not`.

## Grouping and time windows

`group_by` accepts one field path or a list of field paths. For a list, all values form the group key. For example, the SSH threshold uses `src_ip` and `user` so failures for different source addresses or accounts are counted separately. A sequence without per-step grouping continues to use its rule-level `group_by` and the existing `field=value` key format. A sequence with per-step grouping uses the matching `group_names` label for each step's corresponding path, allowing fields from different event schemas to link. If a required grouping field is missing, that event is skipped for the rule or step.

Threshold and sequence windows are measured using each event's `event_time`, not the worker's wall clock. This keeps detection based on when the event occurred, including when events are delayed in transit or replayed. Rule durations use seconds, minutes, or hours, such as `30s`, `5m`, or `2h`.

## Suppression and parallel workers

Each rule has a `suppress` duration. When a detection has the same rule ID and group key as an existing alert within the suppression interval, the existing alert is updated with the latest event time, count, summary, and evidence instead of creating another alert.

Alert persistence runs in a database transaction and takes a PostgreSQL transaction-level advisory lock derived from the rule ID and group key. Workers evaluating the same alert group therefore serialize the create-or-update operation, preventing parallel workers from creating duplicate alerts for that group.

## Rule validation

Rule files are parsed and validated when the detection engine is initialized. Validation checks required fields, supported rule types, event fields and operators, source types, grouping fields, durations, sequence structure, and unique rule IDs. The server does not eagerly run a separate validation pass at Django process startup. Run the validation command before starting or deploying the service:

```sh
python manage.py check_rules
```

The command reports rule metadata or exits with an error describing invalid rules. CI runs `check_rules` before the test suite.

## Replay harness

Replay scenarios live in `tests/replay/scenarios/`. Each scenario specifies a
log file and expected alert pairs of `rule_id` and `group_key`; mixed scenarios
can include sensor, firewall, and health-check records. Sensor and cross-domain
mixed scenarios are generated by `scripts/generate_sensor_scenarios.py`.

The logs in `tests/replay/logs/` include synthetic examples and recorded logs. The scenario tests send those records through the event processing pipeline and compare the produced alerts with the expected pairs. Scenarios with an empty `expect_alerts` list are benign cases and must produce no alerts.

The `test_every_enabled_rule_is_covered_by_a_scenario` meta test checks that every enabled rule ID appears in the expected alerts for at least one scenario. This catches rules without an attack scenario. The separate `replay_log` management command evaluates a log directly without database writes and prints detections grouped by rule and group key.

## Adding a rule

1. Add a YAML file under the appropriate directory in `rules/`, following one of the rule types above.
2. Run `python manage.py check_rules` and correct any validation errors.
3. Add an attack replay scenario and log that exercise the new rule.
4. Add a benign scenario and log that should not trigger it.
5. Run `pytest` and confirm the scenario tests and enabled-rule coverage test pass.

## Current rules

| ID | Title | Type | Severity | ATT&CK technique |
|---|---|---|---|---|
| LNX-001 | SSH brute force against one account | threshold | High | T1110.001 |
| LNX-002 | SSH password spraying | threshold | High | T1110.003 |
| LNX-003 | Successful login after repeated failures | sequence | Critical | T1110 |
| LNX-004 | Repeated sudo failures | threshold | Medium | T1548.003 |
| LNX-005 | New local user account created | match | Medium | T1136.001 |
| WEB-001 | Web scanner burst of 404 responses | threshold | Medium | T1595.002 |
| WEB-002 | SQL injection patterns in request path | match | High | T1190 |
| WEB-003 | Directory traversal attempts | match | High | T1190 |
| PHY-001 | Device stopped reporting | match | High | None |
| PHY-002 | Tamper event detected | match | Medium | None |
| PHY-003 | Repeated tamper events | threshold | High | None |
| PHY-004 | Sensor reading outside its expected range | match | Medium | None |
| PHY-005 | Replayed sensor message | match | High | None |
| PHY-006 | Repeated sensor message loss | threshold | Medium | None |
| PHY-007 | Device clock drift | match | Medium | None |
| XDM-001 | Physical tamper followed by a login on the gateway host | sequence | Critical | None |
| XDM-002 | Gateway network scan followed by device silence | sequence | High | None |
| WIN-001 | Repeated failed logons for one account | threshold | High | T1110.001 |
| WIN-002 | Password spraying against Windows | threshold | High | T1110.003 |
| WIN-003 | Successful logon after repeated failures | sequence | Critical | T1110 |
| WIN-004 | Security audit log cleared | match | High | T1070.001 |
| WIN-005 | Scheduled task created | match | Medium | T1053.005 |
| WIN-006 | Local user account created | match | Medium | T1136.001 |
| WIN-007 | Member added to the local Administrators group | match | High | T1098 |
| WIN-008 | Encoded PowerShell command | match | High | T1059.001 |
| WIN-009 | Certutil used to fetch a file | match | High | T1105 |
| FW-001 | Port scan | threshold | Medium | T1046 |
| FW-002 | High volume of blocked traffic from one source | threshold | Medium | None |

## Limitations

- Detection window state is stored in Redis and is lost if Redis restarts.
- Events arriving out of order beyond a rule's window can be missed.
- Parallel workers can process events slightly out of order.
- Sequences are limited to two steps.
- Rules are signature based and can be evaded with encoding tricks not covered by their patterns.
- Lab attacks run from the same machine as the target, so the source address is `127.0.0.1`.

## Coverage page and Navigator export

The coverage page at `/coverage/` lists mapped rules, scenario counts, and alert
activity. A scenario count shows that at least one replay scenario expects that
rule. It is a tested-scenario count, not proof of complete detection.

The JSON Navigator layer is available at `/coverage/navigator.json`. It
exports mapped rule counts as technique scores for import into a Navigator
layer. Rules without an ATT&CK technique remain listed as custom rules on the
coverage page.
