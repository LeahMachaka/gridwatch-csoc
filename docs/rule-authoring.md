# Rule authoring

Rules are YAML files under `rules/`. The rule validator loads every file and
checks required fields, source types, match fields and operators, durations,
sequence structure, and unique IDs.

## Required rule metadata

Every rule has:

- `id`, `title`, and `description`
- `severity`
- `source_types`
- `type`
- `false_positives`
- `recommendations`

The `enabled` field defaults to true. A rule can have `tags`. An ATT&CK mapping
uses exactly `technique_id`, `tactic`, and `name`:

```yaml
attack:
  technique_id: T1110
  tactic: Credential Access
  name: Brute Force
```

Rules without an ATT&CK mapping omit the `attack` block.

## Match rules

A match rule creates one detection when one event satisfies every condition.
This example is from `LNX-005`:

```yaml
id: LNX-005
title: New local user account created
source_types:
  - linux_auth
type: match
match:
  action: user_created
group_by: user
suppress: 30m
```

The real rule also includes severity, description, false positives,
recommendations, and ATT&CK metadata.

## Threshold rules

A threshold rule counts matching events in a time window. This example is from
`LNX-001`:

```yaml
id: LNX-001
source_types:
  - linux_auth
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

The count is applied to the group key. `threshold.distinct` can count distinct
field values instead. `LNX-002` uses `distinct: user`.

## Sequence rules

A sequence rule compares an ordered pair of steps within a window. This example
is from `LNX-003`:

```yaml
id: LNX-003
source_types:
  - linux_auth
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

The first step can require a count. A sequence can also define per-step source
types and group paths. `XDM-001` uses this form to compare a sensor
`extra.gateway_host` with a Linux authentication `host_or_device` under the
shared `gateway` label.

## Match operators

Conditions in a `match` mapping are combined with AND.

| Operator | Meaning |
|---|---|
| Scalar value | Exact equality |
| `in` | Event value is in the supplied list |
| `not` | Event value is not equal to the supplied value |
| `contains` | A string or collection contains the supplied value |
| `icontains` | A string contains text, ignoring case |
| `regex` | A regular expression matches event text |
| `iregex` | A case-insensitive regular expression matches event text |
| `gte` | Event value is greater than or equal to the supplied value |
| `lte` | Event value is less than or equal to the supplied value |
| `exists` | Field is present and non-null, or absent or null when false |

Fields can use dotted paths such as `extra.status` or `extra.path`. A missing
field does not match operators other than `exists`.

## Grouping, windows, and suppression

`group_by` accepts one field path or a list. A list combines all values into
the group key. Missing grouping values skip the event or sequence step.

Threshold and sequence durations use `30s`, `5m`, or `2h`. The engine uses
event time for these windows.

`suppress` sets the interval in which the same rule ID and group key updates an
existing alert instead of creating another alert. Alert persistence uses a
PostgreSQL transaction-level advisory lock derived from the rule ID and group
key.

## False positives and recommendations

`false_positives` is a non-empty text field describing legitimate activity that
can match. `recommendations` is a list of short investigation actions. Existing
rules use two to four recommendations.

Write recommendations as concrete checks, for example:

```yaml
false_positives: An approved administrator may perform this action.
recommendations:
  - Confirm whether the activity was approved.
  - Review the initiating account and host.
```

## Add a replay scenario

The scenario test compares the exact set of `(rule_id, group_key)` pairs in
`expect_alerts`.

### Single-source format

The scenario YAML names a source type, host, and log file:

```yaml
name: SSH brute force
description: Repeated failed SSH logins for one account and address.
source_type: linux_auth
host: <HOST>
log: ssh_bruteforce.log
expect_alerts:
  - rule_id: LNX-001
    group_key: src_ip=203.0.113.10,user=<USER>
```

The log file contains one raw line per line. The harness processes it through
the normal parser and detection path.

### Mixed format

Mixed scenarios use `format: mixed`, a JSON Lines log, and optional `devices`
or `sources` entries:

```yaml
format: mixed
name: win_bruteforce
description: Repeated failed Windows logons.
log: win_bruteforce.jsonl
expect_alerts:
  - rule_id: WIN-001
    group_key: host_or_device=<HOST>,user=<USER>
```

Mixed JSON Lines can contain source records, sensor records, firewall records,
health checks, baseline actions, volume checks, and queue or worker checks.
The harness processes entries in file order.

Add a benign scenario with `expect_alerts: []` and verify that no alerts are
created.

## Run checks

Validate all rules:

```sh
python manage.py check_rules
```

Run the full test suite:

```sh
pytest
```

Run a focused replay test:

```sh
pytest tests/test_replay.py
```

Evaluate a log without database writes:

```sh
python manage.py replay_log tests/replay/logs/ssh_bruteforce.log \
  --source-type linux_auth --host <HOST>
```

Replay a scenario through the live HTTP API, queue, worker, and detection
engine:

```sh
python manage.py replay_live <SCENARIO> \
  --base-url http://web:8000 --wait 60
```

## Review checklist

- The rule ID is unique.
- The rule uses the correct source types.
- Match conditions use supported fields and operators.
- Grouping fields are present in the expected event shape.
- Threshold and sequence windows are measured with event time.
- Suppression duration is appropriate.
- The description states the behavior clearly.
- `false_positives` explains legitimate matching activity.
- Recommendations are concrete and short.
- ATT&CK fields are present for mapped rules.
- A positive replay scenario expects the exact rule and group key.
- A benign scenario confirms no alert.
- `check_rules`, `pytest`, and the relevant replay command pass.
