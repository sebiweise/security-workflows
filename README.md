# security-workflows

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=sebiweise_security-workflows&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=sebiweise_security-workflows)

One reusable GitHub Actions workflow that security-scans a repository, private
ones included, with open-source tools only: no account, no token, no line limit.

| Step | Tool | Finds | Fails the job on |
|---|---|---|---|
| `semgrep` | [Semgrep CE](https://github.com/semgrep/semgrep) | Insecure code (SAST): TS/JS, React, Next.js, Python, Dockerfiles | `CRITICAL`, `HIGH`, `ERROR` (configurable) |
| `trivy` | [Trivy](https://github.com/aquasecurity/trivy) | Known vulnerabilities in lock files, misconfigured Dockerfiles | `CRITICAL` with a fixed version available |
| `gitleaks` | [Gitleaks](https://github.com/gitleaks/gitleaks) | Secrets anywhere in the git history | any finding |

Everything else is still listed in the job log and the run's summary page, and
the raw JSON reports are uploaded as an artifact (kept 14 days). A failed
upload, e.g. because the artifact quota is full, does not fail the job.

All three run in one job, `scan`, because GitHub bills every job in full
minutes. A failing tool does not stop the others. In a ruleset, require the
check `scan / scan` (up to v1 there was one check per tool).

On a `push` that only merges a pull request the job is skipped, which costs
nothing: the pull request itself was scanned. Commits pushed directly are
scanned.

Results do not appear in the repo's Security tab: uploading SARIF there needs
GitHub Advanced Security on private repos. Dependabot alerts and security
updates do not, and complement this; keep them enabled.

## Use

`.github/workflows/security.yml` in the repo to scan:

```yaml
name: Security

on:
  pull_request:
  push:
    branches: [master]
  # New CVEs are published against code that has not changed.
  schedule:
    - cron: "23 5 * * 1"
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: security-${{ github.ref }}
  cancel-in-progress: true

jobs:
  scan:
    uses: sebiweise/security-workflows/.github/workflows/scan.yml@v2.0.0
```

Reference a release tag; the repo's Dependabot `github-actions` entry then
bumps it on every new release tag here.

This repo is public, so any repo, private or not and under any account, can
call it. To change the rules for your own repos, fork it and point `uses:` at
the fork.

### Inputs

| Input | Default | |
|---|---|---|
| `semgrep`, `trivy`, `gitleaks` | `true` | Set to `false` to skip a tool, e.g. `gitleaks: false` where it already runs elsewhere. |
| `semgrep-rules` | `p/default p/owasp-top-ten p/typescript p/react p/nextjs p/python p/dockerfile` | [Registry](https://semgrep.dev/explore) rulesets. |
| `semgrep-fail-on` | `CRITICAL HIGH ERROR` | Semgrep severities that fail the job. |
| `runs-on` | `ubuntu-latest` | Runner label for the job, e.g. a self-hosted runner. It needs bash, git (for the full-history checkout Gitleaks scans), jq 1.6 or later and Docker; if Docker is reached through a mounted socket, the work directory must have the same path on the host (the tools are `docker run` with the workspace mounted). |

A private repo can keep the switch in a repository variable, so the scan
falls back to the hosted runner when the variable is unset:

```yaml
jobs:
  scan:
    uses: sebiweise/security-workflows/.github/workflows/scan.yml@v2.0.0
    with:
      runs-on: ${{ vars.LINUX_RUNNER || 'ubuntu-latest' }}
```

Do not point a public repo at a self-hosted runner: a pull request from a fork
would run its code there.

### False positives

| Tool | Suppress with |
|---|---|
| Semgrep | `// nosemgrep: <rule-id>` (or `nosem`) on the line, or a path in `.semgrepignore` |
| Trivy | The finding's ID (e.g. `CVE-2026-12345`) on a line of `.trivyignore`, or a `trivy:ignore:<ID>` comment in the IaC formats that support inline ignores (e.g. Terraform) |
| Gitleaks | The fingerprint from the log on a line of `.gitleaksignore`, or a `gitleaks:allow` comment on the line. A real leaked secret has to be rotated; ignoring it does not un-leak it. |

Each of these hides a finding, so watch for them in review; the tools may
accept other inline forms too. The scanner configuration itself is fixed by
`scan.yml`: a `trivy.yaml` or
`.gitleaks.toml` in the scanned repo is not read, a `.gitattributes` there
cannot hide text files from Gitleaks (files git detects as binary, by a NUL
byte, are skipped as usual), and a missing, empty or malformed report fails
the job.

## Maintenance

The three tools run from their official images, pinned by tag and digest in
`scan.yml`. Dependabot does not see those, so bump them by hand:

```sh
docker buildx imagetools inspect semgrep/semgrep:<version>
docker buildx imagetools inspect ghcr.io/aquasecurity/trivy:<version>
docker buildx imagetools inspect ghcr.io/gitleaks/gitleaks:<version>
```

Then tag a release (`v1.0.1`, ...) so the calling repos get a Dependabot PR.
