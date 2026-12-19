<p align="center">
  <img src="docs/assets/gawblin-wordmark.svg" width="720" alt="Green pixel-art goblin beside the GAWBLIN wordmark">
</p>

# Gawblin

Gawblin scans Git history for exposed API keys, tokens, and other credentials. It runs Gitleaks locally and turns findings into masked reports with provider attribution, severity, and rotation guidance where available.

The goblin is the mascot shared by this project and its terminal welcome screen. The pixel lettering carries that terminal style into the repository.

## Why use Gawblin?

| Use case | What Gawblin adds |
|---|---|
| Audit your own repository before publishing | Scan committed history, including values removed from the current tree. |
| Investigate a suspected leak | Locate findings by path, line, and commit and follow provider-specific remediation where available. |
| Prioritize cleanup across an owned account | Use an optional read-only provider connection to rank findings linked to active key records. |
| Add a CI check | Export structured JSON and use exit codes to distinguish findings from operational errors. |
| Clean up local Git history | Preview the changes, verify a recovery mirror, and confirm the rewrite in the terminal. |

## Quick start

Source installs require Python 3.10+, Git, and Gitleaks 8.30.1 on PATH.

```sh
git clone https://github.com/Oweash/gawblin.git
cd gawblin
python -m pip install -e .
gawblin scan /path/to/your-repo
```

On Windows x64, the **gawblin-windows-x64** artifact from a successful build contains a wheel with Gitleaks bundled. Install the downloaded wheel in PowerShell.

```powershell
python -m pip install .\gawblin-0.1.0-py3-none-win_amd64.whl
gawblin welcome
gawblin scan .\your-repo
```

Use the guided installers in `scripts/install.ps1` and `scripts/install.sh` to install into a dedicated virtual environment.

## Reports and exit codes

```sh
gawblin scan /path/to/your-repo --format markdown --output report.md
gawblin scan /path/to/your-repo --format json --output report.json
gawblin scan /path/to/your-repo --priority high
```

Markdown is the default and prints to the terminal unless you specify an output file. JSON uses schema v2 with sections for location, detection, provider, activity, severity, and remediation. Treat reports as private because they contain repository locations and masked matches.

| Exit code | Meaning |
|---|---|
| `0` | Scan completed with zero reportable findings |
| `1` | Scan completed with findings, including findings outside an output filter |
| `2` | An operational or usage error occurred |

## Provider status

A plain scan is offline. Set `--provider-config FILE` on the same scan to add
account metadata. Use a config file outside the checkout and an identity you
control with read access to the named account and resource. Gawblin matches a
provider-issued key ID or a trusted issuance binding locally. It sends only
metadata requests authenticated with the configured identity.

For example, use the AWS optional SDK and configure a separate AWS profile with
read access to the specified IAM user's key inventory.

```powershell
python -m pip install ".[aws]"
gawblin scan . --provider-config C:\Security\provider-config.json --format json --output report.json
```

```json
{
  "version": 1,
  "connections": [
    {
      "provider": "aws",
      "scope": "123456789012",
      "identity": "profile:gawblin-reader",
      "options": {"user": "deployment"}
    }
  ]
}
```

A record can say Active or Inactive. Missing records, ambiguous IDs, denied
access, unsupported types, and insufficient metadata yield Unknown. Provider
record status describes the key matched by Gawblin. The discovered secret value
stays local. Findings linked to active keys appear first. An isolated key ID
does not promote a finding to confirmed active severity.

| Connector | Identity and scope configuration | Evidence exposed in the report |
|---|---|---|
| AWS IAM | `profile:NAME`, account ID, `options.user`; install `.[aws]` | Access key record state |
| Google Cloud IAM | `env:VAR` for a separately provisioned metadata reader, project ID, `options.service_account` | Disabled state and validity window |
| OCI | `profile:NAME`, tenancy scope, `options.user_id`; install `.[oci]` | Public key fingerprint and lifecycle state |
| Cloudflare | `env:VAR`, approved account scope, `options.account_id` | Account token state |
| GitLab | `env:VAR`, approved scope, `options.endpoint` and the applicable project or group ID | Token expiration and revocation or activity fields |
| Entra | `env:VAR`, approved tenant scope, `options.application_id` | Expiry evidence |
| Databricks | `env:VAR`, approved workspace scope, `options.endpoint` | Expiry evidence |
| Snowflake | `env:VAR` for the reader's OAuth token, approved account scope, `options.account` and `options.user`; install `.[snowflake]` | PAT state for a matching issuance |
| Vault | `env:VAR`, approved Vault scope, `options.endpoint` and optional `options.namespace` | Expiry evidence for a matching accessor |
| HCP Terraform | `env:VAR`, approved user scope, provisioned token record ID | Expiry evidence |
| Azure DevOps | Detection coverage only pending a metadata-only connector | Unknown |

Pre-provision a binding for opaque findings that lack a usable identifier. A
binding carries `provider`, `credential_type`, `scope`, `identifier`, and
`fingerprint` in the config's `bindings` array. Set `fingerprint_key_env` to
the name of an environment variable holding a separately managed 32-byte key
as 64 hexadecimal characters. At issuance, compute the HMAC-SHA256 hex digest
over the compact ASCII JSON array
`["gawblin-binding-v1", provider, credential_type, scope, secret_value]`.
The binding contains no status and is never transmitted. Gawblin fetches the
status independently at scan time. Snowflake bindings use
`TOKEN_NAME@YYYY-MM-DDTHH:MM:SSZ` as the issuance identifier. The SDKs and
transports are covered by mocked tests. Validate permissions and response
behavior in a controlled provider account before depending on a lookup.

Use `--repository-exposure public`, `shared`, or `private` if you know the
checkout's exposure, and `--priority high` to filter the report. Markdown groups
findings by activity and severity. JSON schema version 2 uses nested
`location`, `detection`, `provider`, `activity`, `severity`, and `remediation`
fields. For example, the old top-level finding `file` is now `location.file`,
`provider` is `provider.id`, and `priority` is `severity.level`. Full scan and
displayed counts are available in the summary. The exit code uses the full scan.

Provider status replaces the scan flags `--review`, `--reviews`,
`--reviewed-only`, `--save-reviews`, `--live-check`, `--alert-evidence`, and
`--alert-trust`. The review sidecar is still supported exclusively for
authorization of a selected history rewrite.

## History cleanup and recovery

Install the optional dependency with `python -m pip install -e ".[history]"`. Rotate exposed credentials with the issuer and coordinate history changes with collaborators.

A selected destructive rewrite requires a local maintainer evidence file. Map
the exact finding ID to `{"credential_status":"confirmed-credential",
"activity_status":"unknown","evidence":{"source":"code-review",
"observed_on":"2026-12-13"}}` using the date of your actual review. Provider
lookup results do not authorize a rewrite.

For a targeted preview, copy the specific finding ID from a fresh report:

```powershell
gawblin rewrite . --finding-id FINDING_ID --dry-run
```

After confirming the credential or confidential value and rotating a real
credential where possible, record the confirmed finding in your maintainer
reviews. An authorized maintainer can then run:

```powershell
gawblin rewrite . --finding-id FINDING_ID --reviews .\reviews.json
```

This targets the selected value wherever it occurs in the covered local Git
refs. The command re-scans, rejects an ambiguous or stale ID, verifies a
recovery backup, and requires the existing typed approval before editing
history. Previewing without approval makes no repository changes.

Use `rewrite --dry-run` to see masked findings and counts without creating a
backup or changing the worktree. An actual rewrite first verifies an independent
sibling mirror, displays the same preview and requires the exact terminal
confirmation `REWRITE HISTORY`. If Git refs, HEAD, configuration, the index
or the worktree change before the rewrite starts, run a new preview.
With `scan --rewrite-history`, the Markdown or JSON report includes the rewrite
outcome alongside the original findings and rotation guidance.

The rewrite replaces literal values in text and binary blobs and in commit
and tag messages. It retains local branches, tags, remote-tracking refs and
other supported refs. Existing remote configuration stays byte-for-byte
intact. Git replaces commit IDs as needed and strips signatures from rewritten
history. Stale replace refs are removed and reflogs expire during cleanup.

Use a standalone, clean SHA-1 worktree with a committed HEAD and no in-progress
Git operations. Remove ignored and untracked files from the worktree ahead of
time. For a repository with a stash, preserve the needed stash commits on named
branches and clear the stash before retrying. Linked worktrees, bare or shallow
repositories, alternate or partial object stores, submodules, external Git
configuration and existing filter-repo metadata require a separate workflow.

The protected mirror retains original referenced history, HEAD and a copy of
local configuration, including any exposed values in the original objects.
Restrict access to its directory. Gawblin keeps it after a decline or failure.
`restore` verifies the mirror and recreates the original refs, configuration
and checked-out contents at a new destination outside the original repository,
the backup, and any Git metadata or bare repository directories.
Reflogs, unreachable objects and worktree-only data are outside the backup’s
recovery scope.

## Synthetic benchmark

From the source checkout with Gawblin installed, choose a fresh path or an
empty private directory whose parent already exists. This example measures
one repository per repetition and records the two-repository workload as
`budget-denied` under a 1 MiB budget.

```bash
python -m benchmark.score --sequential --root ./benchmark-lab --sizes 1 2 --budget-bytes 1048576
```

The runner compares Gawblin with Gitleaks 8.30.1 on the same synthetic Git
history and removes each disposable repository before creating the next.
It runs one warm-up and five measured repetitions per accepted size. The JSON
includes precision, recall, F1, wall-time samples, and the minimum, median,
and maximum. CPU use, peak memory, and peak storage are unmeasured.

Add `--trufflehog` for an optional comparison with an already installed
TruffleHog 3.100.1 on supported non-Windows systems. The runner checks its
version and required options, then uses a local repository with updates and
verification disabled. A missing executable or unsupported setup appears as
`blocked` in the result.

## Development

```sh
python -m pip install -e ".[dev,history]"
python -m ruff check src/gawblin benchmark tests
python -B -m pytest -q -p no:cacheprovider
```

The test suite uses synthetic Git repositories and mocked provider metadata. CI runs on Windows, macOS, and Linux. See [the architecture notes](docs/design.md) and the [security reporting policy](SECURITY.md).

## License

[MIT](LICENSE)
