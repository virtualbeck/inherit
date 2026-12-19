# Cloud Control

Resources with no Terraform mapping, or mapped to a type with no hydrator
yet, are described through Cloud Control's read-only `GetResource` and recorded under `cloudcontrol` in `inventory.json`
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
| `AWS::EC2::NetworkInsightsAccessScope` | `aws_ec2_network_insights_access_scope` | ID | 2026-12-18, 12 scopes in 3 accounts | 12 import, 0 change |
| `AWS::Transfer::Workflow` | `aws_transfer_workflow` | ID | 2026-12-18, 1 workflow | 1 import, 0 change |
| `AWS::ResourceGroups::Group` | `aws_resourcegroups_group` | name | 2026-12-18, 1 tag-filter group | 1 import, 1 in-place (query whitespace, tags) |

## Adding a type

1. Scan an account that has the type: it shows under `described` in
   `coverage.json`.
2. `make ccdraft INV=<scan>/inventory.json [CFN=AWS::X::Y]` (offline) reports,
   per described type not yet allowlisted, what the generic rules fill, which
   required attributes block emitting, which properties have no attribute
   (with suggested renames) or need reshaping in code, and prints a draft
   entry. The Terraform type comes from the resource's mapping or a name
   match (`-tf` overrides it).
3. Paste the entry into `allowlist` in `internal/describe/hydrate.go`. Check
   the import ID in the provider docs: the draft can't tell an ARN import
   from an identifier one unless Cloud Control's identifier is the ARN. Add
   `Supports` limits for shapes the account doesn't show.
4. `make ccplan INV=<scan>/inventory.json` rebuilds the config from the
   recorded descriptions (no rescan) and runs `tofu plan` on just those
   resources. Adjust `Renames` until it passes; review any in-place changes.
5. Add a made-up fixture to `cloudControlFixtures`
   (`internal/emit/cloudcontrol_validate_test.go`) so CI validates the type,
   and a row to the table above.
