# Secably Website Security Scan

[![Tests](https://github.com/Secably/scan-action/actions/workflows/test.yml/badge.svg)](https://github.com/Secably/scan-action/actions/workflows/test.yml)

GitHub Action that runs a [Secably](https://secably.com/?utm_source=github&utm_medium=action&utm_campaign=scan_action)
security scan against your site on every deploy or on a schedule, writes the
findings to the job summary and fails the job when anything reaches the
severity you set.

One scan covers three areas:

- **Web**: missing security headers, CORS misconfiguration, information
  disclosure, TLS setup. With `deep: true` (paid plans) it crawls the site and
  runs active OWASP Top 10 tests (SQL injection, XSS, SSRF, path traversal and more).
- **TLS**: certificate trust, hostname match, expiry, weak protocols.
- **DNS and email**: SPF, DMARC, DNSSEC, CAA, nameserver redundancy.

`scan-type: port` runs a TCP port scan of the host instead.

## Quick start

1. Create an API key at <https://secably.com/dashboard/api-keys/>.
2. Save it as a repository secret named `SECABLY_API_KEY`
   (Settings, Secrets and variables, Actions).
3. Add a workflow:

```yaml
name: Security scan
on:
  push:
    branches: [main]
  schedule:
    - cron: '0 6 * * 1'   # every Monday 06:00 UTC
  workflow_dispatch:

jobs:
  secably:
    runs-on: ubuntu-latest
    steps:
      - uses: Secably/scan-action@v1
        with:
          api-key: ${{ secrets.SECABLY_API_KEY }}
          target: https://www.example.com
          fail-on: high
```

The job fails with exit code 2 when a high or critical finding is present, and
the summary page of the run shows a table like this:

| Critical | High | Medium | Low | Total |
|---:|---:|---:|---:|---:|
| 0 | 0 | 1 | 3 | 4 |

| Severity | Area | Finding |
|---|---|---|
| medium | web | Missing Security Headers |
| low | dns | DNSSEC Not Enabled |
| low | dns | Missing CAA Records |
| low | dns | Single DNS Provider |

Each finding is also added as an annotation: errors for findings that fail the
gate, warnings for the rest.

## Inputs

| Input | Default | Description |
|---|---|---|
| `api-key` | required | Secably API key, pass it from a secret. |
| `target` | required | URL or host, e.g. `https://staging.example.com` or `example.com`. |
| `scan-type` | `website` | `website` (web, TLS, DNS) or `port`. |
| `deep` | `false` | `true` runs the full active website scan (paid plans). |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low`, or `none` to report without failing. |
| `timeout` | `600` | Seconds to wait for the scan to finish. |
| `summary` | `true` | Write the findings table to the job summary. |
| `report-path` | `secably-report.json` | File for the full JSON result. |
| `api-url` | `https://secably.com` | API base URL. |

## Outputs

| Output | Description |
|---|---|
| `scan-id` | Secably scan ID. |
| `status` | `passed`, `failed` (gate) or `error`. |
| `total` | Number of findings. |
| `critical`, `high`, `medium`, `low` | Findings per severity. |
| `report-path` | Path to the JSON report. |

## More examples

### Scan a preview deployment after it goes live

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    outputs:
      url: ${{ steps.deploy.outputs.url }}
    steps:
      - id: deploy
        run: ./deploy.sh   # prints url=https://pr-42.preview.example.com to $GITHUB_OUTPUT

  scan:
    needs: deploy
    runs-on: ubuntu-latest
    steps:
      - uses: Secably/scan-action@v1
        with:
          api-key: ${{ secrets.SECABLY_API_KEY }}
          target: ${{ needs.deploy.outputs.url }}
          fail-on: critical
```

### Report only, keep the JSON as an artifact

```yaml
      - uses: Secably/scan-action@v1
        id: secably
        with:
          api-key: ${{ secrets.SECABLY_API_KEY }}
          target: https://www.example.com
          fail-on: none
      - uses: actions/upload-artifact@v4
        with:
          name: secably-report
          path: ${{ steps.secably.outputs.report-path }}
      - run: echo "High findings: ${{ steps.secably.outputs.high }}"
```

### Nightly deep scan of several sites

```yaml
on:
  schedule:
    - cron: '30 2 * * *'

jobs:
  scan:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        target: [https://www.example.com, https://app.example.com, https://api.example.com]
    steps:
      - uses: Secably/scan-action@v1
        with:
          api-key: ${{ secrets.SECABLY_API_KEY }}
          target: ${{ matrix.target }}
          deep: 'true'
          fail-on: medium
          timeout: '1500'
```

### Port scan of a server

```yaml
      - uses: Secably/scan-action@v1
        with:
          api-key: ${{ secrets.SECABLY_API_KEY }}
          target: 203.0.113.10
          scan-type: port
          fail-on: none
```

## Requirements and limits

- Runs on Linux, macOS and Windows runners. The action uses the Python that
  ships with GitHub-hosted runners and has no dependencies.
- API keys are available on paid plans; see <https://secably.com/pricing/>.
- Scan only systems you own or have written permission to test.

## Related

- [secably CLI](https://github.com/Secably/secably-cli) (`pip install secably`):
  the same scan from any CI with `secably scan URL --fail-on high`, plus local
  TLS, header, DNS and subdomain checks without an account.
- [Secably Security Check](https://github.com/Secably/secably-security-check):
  account-free action for TLS expiry and security header grades.
- [Secably MCP server](https://github.com/Secably/secably-mcp) for AI agents.

Secably is operated by BuildTM LLC. Questions: hello@secably.com.

## License

MIT, see [LICENSE](LICENSE).
