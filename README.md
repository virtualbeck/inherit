# inherit

Inherited an AWS account that isn't infrastructure-as-code? Start here.

`inherit` is one small binary that runs **on your machine**, discovers what's
in an AWS account using **read-only AWS APIs only**, and writes a working
OpenTofu/Terraform project describing it, ready to `init` / `validate` /
`plan` / `import`.

```sh
inherit scan --profile my-readonly-profile     # discover + generate ./inherit-<account>/
inherit plan   inherit-<account>                # tofu init + validate + plan
inherit import inherit-<account>                # bring every resource into local state
```

![inherit scanning, planning and importing a simulated AWS account](docs/demo.gif)

<sub>A simulated account (999999999999), paced to real timings. Source: [`demo/demo.tape`](demo/demo.tape).</sub>

## What it does and doesn't do

- `inherit scan` makes **no network calls except read-only AWS APIs**
  (`Describe*` / `List*` / `Get*` + `sts:GetCallerIdentity`). A signing-time
  guard rejects anything else before it leaves the process.
- It never writes, changes, or deletes anything in your account.
  `inherit import` uses classic `import`, which only ever calls the
  provider's `Read`. `inherit import --fast` batches imports through `apply`,
  but only on a plan it has first verified contains nothing but no-op
  imports (see [How it works](#how-it-works)).
- Nothing is sent anywhere else. Your inventory, your secrets and your
  generated project stay on your disk.

## How it works

1. **Discover.** `resourcegroupstaggingapi:GetResources` swept across every
   enabled region in parallel, plus direct and Cloud Control listers for
   resources that never carried a tag, and gap-fillers for what that API
   never returns.
2. **Hydrate.** A per-resource-type fetcher calls the specific
   `Describe`/`Get` operations for full configuration. Resources with no
   Terraform mapping or hydrator are described through Cloud Control's
   `GetResource` instead, into `inventory.json`. Only types a real plan has checked
   ([docs/CLOUDCONTROL.md](docs/CLOUDCONTROL.md)) also get HCL.
3. **Prune.** Drop unused, default resources from the report, when unused.
4. **Redact.** As described under [Secrets](#secrets).
5. **Generate.** The AWS provider's own JSON schema tells the
   generator every attribute's kind and type, and output is written with
   `hclwrite`, so the HCL is valid by construction.
6. **Import.**
   a. `inherit import` runs one classic `import` per resource, safe but slow.
   b. `inherit import --fast` batches instead, never applies a batch blind.

More detail on the internals: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Installation

### macOS / Linux

```sh
curl -fsSL https://raw.githubusercontent.com/virtualbeck/inherit/main/install.sh | sh
```

Or grab an archive from [Releases](https://github.com/virtualbeck/inherit/releases)

### Windows

Download `inherit_<version>_windows_<arch>.zip` from
[Releases](https://github.com/virtualbeck/inherit/releases) and extract
`inherit.exe`. It isn't code-signed, so SmartScreen flags it on first run (**More info > Run
anyway**).

### From source

```sh
go install github.com/virtualbeck/inherit/cmd/inherit@latest   # Go 1.27+
```

## Usage

```
inherit scan       discover the account (read-only) and generate the project
inherit generate   regenerate the project from an existing inventory.json (offline)
inherit plan       tofu init + validate + plan against a generated project
inherit import     plan, plus state-only import of every resource (--fast: batched)
```

`plan` and `import` keep `tofu init` and `validate` quiet, printing
`tofu init ... ok` (or `failed`, followed by tofu's full output). The plan
itself is printed in full; on OpenTofu 1.8+ it runs with `-concise`, which
drops the per-resource "Refreshing state..." progress lines.

Authenticate however you normally do (env vars, SSO, a profile): `inherit`
reads the standard AWS SDK chain and shows you the account, identity and
regions it resolved before doing anything. A read-only identity is enough:
the AWS-managed `ReadOnlyAccess` policy, or
[docs/iam-policy.json](docs/iam-policy.json) (read-only verbs only).

```sh
inherit scan                                     # every enabled region, confirm prompt
inherit scan --profile prod-readonly -y          # pick a profile, skip the prompt
inherit scan --regions us-east-1,eu-west-1       # narrow the regions
inherit scan --services-exclude cloudformation,guardduty    # skip whole services
inherit scan --services-exclude cloudformation:stackset     # ...or one resource type
inherit scan --services-include ec2,s3           # scan ONLY these services
inherit scan --include-ephemeral                 # keep snapshots / AMIs / backups / running ECS tasks
inherit scan --include-defaults                  # keep default VPCs + per-region singletons
inherit scan --baseline '^123456789012-reports$'  # also treat matching resources as org baseline
inherit scan --include-baseline                  # emit org baseline too (left out by default)
inherit scan --describe-unmapped=false           # don't describe unmapped/hydrator-less resources through Cloud Control
inherit scan -e prod                             # label the example state key in backend.tf
inherit scan --for-each=false                    # one block per resource, no for_each folding
inherit scan --debug                             # per-region counts + every hydration error

inherit plan inherit-123456789012
inherit import inherit-123456789012              # one `import` per resource, Read-only
inherit import --fast inherit-123456789012       # far faster on hundreds of resources
inherit generate inherit-123456789012            # re-render after upgrading inherit
inherit plan --tf-bin terraform inherit-123456789012   # use terraform instead of tofu
```

`plan` and `import` prefer `tofu` and fall back to `terraform`. `import`
exits non-zero if any resource failed to import (it still runs the final
`plan`, which shows exactly what's missing); re-running it picks up where it
left off, skipping everything already in state. Ctrl-C is safe: tofu is
interrupted gracefully and `--fast` removes its temporary override files
before exiting.

Each run is one account into one directory: `./inherit-<account>` by default,
with a unix-timestamp suffix if that already exists (re-generating into a
prior run's directory can leave stale state behind). `--out` picks your own
path, used as given.

`scan` is a point-in-time snapshot. If something changes in the account
between `scan` and `import`, `tofu plan` will tell you (for example, "Cannot
import non-existent remote object" for something deleted in between).

### What you get

```
inherit-123456789012/
  inventory.json          what was discovered (secrets redacted)
  inventory.secrets.json  the redacted values (gitignored; never commit it)
  coverage.json           type counts only: hydrated, awaiting a hydrator, unmapped, described, cloudcontrol_hydrated, failed, skipped, baseline
  .gitignore              secrets, state and plan files, .terraform/
  versions.tf             required OpenTofu/provider versions
  providers.tf            the aws provider, plus one alias per extra region
  main.tf                 the root module: every category module, wired together
  imports.tf              one import {} block per resource
  backend.tf              local state by default, with a commented S3 skeleton
  UNMANAGED_FIELDS.md     attributes left to ignore_changes (only if anything was redacted)
  README.md
  modules/<category>/     compute, network, database, storage, security, ...
```

### Organization baseline

Accounts in an AWS Organization carry resources that governance stamps into
every account and region: Control Tower, SSM Quick Setup, StackSet stacks and
their children, GuardDuty's SSM association, and account settings such as
Security Hub (the hub, finding aggregator, standards and controls, only where
another account administers it), the Resource Explorer index and DefaultView,
and SSM service settings. `scan` marks them with a `baseline` reason in `inventory.json` and
leaves them out of the project, since governance, not the account, owns them;
a region holding only baseline is dropped like an empty one. `--baseline
<regex>` (repeatable) adds organization-specific patterns, matched against
IDs, ARNs and config values. `--include-baseline` emits them anyway.

### Secrets

The generated project never contains those values. Each affected attribute is
listed under the resource's `lifecycle { ignore_changes = [...] }`, so the
project plans clean on day one, and `UNMANAGED_FIELDS.md` lists every one with
the ARN to look up in `inventory.secrets.json` when you're ready to wire it to
a secret store. 
- Secrets Manager values, RDS/Redshift master passwords and SSM `SecureString`
  values are never read in the first place. 
- ECS container `environment[]` values are **not** redacted: nothing reliably
  tells a secret apart from plain config
- Cloud Control descriptions of unmapped resources never include write-only
  properties (passwords and the like). On top of that, any string under a
  secret-sounding name (`password`, `secret`, `token`, `private_key`,
  `credential`, `user_data`, ...) and any access key ID is redacted, in the
  description and in any config built from it

Note that `terraform.tfstate` holds real attribute values once you import.
It's gitignored; treat it as sensitive.

## Known limitations

A few provider-only directive attributes have no AWS-side data at all (Lambda
`publish`, an SNS subscription's `confirmation_timeout_in_minutes`, a
CloudFormation StackSet's `call_as`, ...). They show a one-time diff on the
first `plan` after import because the provider's `Read` never populates them.
That's harmless: one no-op `apply` settles it.

Lambda code isn't recoverable from the API. Functions without an S3 or image
source point at a placeholder zip in their module, which you swap for the
real build.

## Development

```sh
make             # vet + test + build ./bin/inherit
make test        # go test ./...
make integration # + real tofu init/validate runs (needs tofu/terraform + network)
make lint        # golangci-lint
make dist        # release archives for linux/darwin/windows x amd64/arm64 in dist/
make coverage    # regenerate docs/COVERAGE.md from the hydrator registry
make schema      # re-bundle the latest hashicorp/aws 6.x provider schema
make demo        # re-render the demo GIF/video with VHS (needs docker)
```

The website is `site/index.html`, published by GitHub Pages on every change.

The demo is a [VHS](https://github.com/charmbracelet/vhs) tape that drives
`demo/bin/inherit`, a stand-in that replays recorded output for a simulated
account (`demo/replay/`), so it needs no AWS access. The tape's `Sleep`s set
the pacing to match real runs.

## License

Apache-2.0. See [LICENSE](LICENSE).
