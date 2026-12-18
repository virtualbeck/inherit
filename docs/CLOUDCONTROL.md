# Cloud Control

Resources with no Terraform mapping are described through Cloud Control's
read-only `GetResource` and recorded under `cloudcontrol` in `inventory.json`
(`internal/describe`). For an allowlisted CloudFormation type that description
also becomes Terraform config, so the resource is generated and imported like
any other. `coverage.json` counts those under `cloudcontrol_hydrated`, apart
from `hydrated_by_type`.

## The allowlist

A type joins `allowlist` in `internal/describe/hydrate.go` only after a real,
read-only plan of real resources shows no creates, deletes or replacements.
Property shapes no plan has seen (a Lightsail instance with add-ons, say) stay
described only.

| CloudFormation type | Terraform type | Import ID | Plan-tested | Result |
| --- | --- | --- | --- | --- |
| `AWS::KinesisVideo::Stream` | `aws_kinesis_video_stream` | ARN | 2026-12-18, 16 streams | 16 import, 0 change |
| `AWS::Lightsail::Instance` | `aws_lightsail_instance` | name | 2026-12-18, 1 instance, no add-ons | 1 import, 0 change |

## Adding a type

1. Scan an account that has the type: it shows under `described` in
   `coverage.json`.
2. Add an entry to `allowlist`: Terraform type, import ID, and any `Renames`
   or `Supports` limits. Most names map on their own: `Generic()` snake-cases
   property names, and `generalize` unwraps `<Type>Config`, turns
   `<Type>Name` into `name` and objects bound for string attributes into JSON.
3. `make ccplan INV=<scan>/inventory.json` rebuilds the config from the
   recorded descriptions (no rescan) and runs `tofu plan` on just those
   resources. Fix renames until it passes; review any in-place changes.
4. Add a made-up fixture to `cloudControlFixtures`
   (`internal/emit/cloudcontrol_validate_test.go`) so CI validates the type,
   and a row to the table above.
