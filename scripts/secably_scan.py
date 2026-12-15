#!/usr/bin/env python3
"""Run a Secably hosted scan from GitHub Actions and gate the job on severity.

Standard library only, so it runs on any GitHub-hosted or self-hosted runner
with Python 3.8+. Configuration comes from INPUT_* environment variables set
by action.yml.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

SEVERITIES = ["critical", "high", "medium", "low"]
TOOLS = {"website": "website_scanner", "port": "port_scanner"}
USER_AGENT = "secably-scan-action/1"


class ScanError(RuntimeError):
    """Raised when the API rejects the request or the scan fails."""


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def request(base: str, method: str, path: str, api_key: str, payload=None, timeout=30.0):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        f"{base.rstrip('/')}{path}",
        data=data,
        method=method,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
            "X-API-Key": api_key,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            msg = json.loads(body).get("error") or body
        except ValueError:
            msg = body
        if exc.code in (401, 403):
            raise ScanError(
                "Secably rejected the API key. Create a key at "
                "https://secably.com/dashboard/api-keys/ and store it as the "
                "SECABLY_API_KEY repository secret."
            ) from None
        if exc.code == 429:
            raise ScanError(f"Rate limited by Secably: {msg}") from None
        raise ScanError(f"HTTP {exc.code}: {str(msg)[:300]}") from None
    except urllib.error.URLError as exc:
        raise ScanError(f"Cannot reach the Secably API: {exc.reason}") from None


def run_scan(base, api_key, tool, target, parameters, max_wait, poll=5.0, sleep=time.sleep):
    created = request(base, "POST", "/api/v1/tools/scan/", api_key,
                      {"tool": tool, "target": target, "parameters": parameters})
    scan_id = created.get("id")
    if not scan_id:
        raise ScanError(f"Unexpected response from Secably: {created}")
    waited = 0.0
    while True:
        status = request(base, "GET", f"/api/v1/tools/scan/{scan_id}/", api_key)
        state = status.get("status")
        if state == "completed":
            return status
        if state == "failed":
            raise ScanError(f"Scan {scan_id} failed: {status.get('error') or 'unknown error'}")
        if waited >= max_wait:
            raise ScanError(f"Scan {scan_id} did not finish within {int(max_wait)} seconds")
        sleep(poll)
        waited += poll


def collect_findings(scan: dict) -> list:
    res = scan.get("result") or {}
    found = []
    for item in res.get("vulnerabilities") or []:
        found.append(dict(item, source="web"))
    for section in ("dns", "ssl"):
        for item in (res.get(section) or {}).get("security_issues") or []:
            found.append(dict(item, source=section))
    found = [f for f in found if isinstance(f, dict)]
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(found, key=lambda f: order.get(str(f.get("severity", "")).lower(), 99))


def count_by_severity(findings: list) -> dict:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        sev = str(f.get("severity", "")).lower()
        if sev in counts:
            counts[sev] += 1
    return counts


def gate(findings: list, fail_on: str) -> list:
    fail_on = (fail_on or "none").lower()
    if fail_on not in SEVERITIES:
        return []
    allowed = SEVERITIES[: SEVERITIES.index(fail_on) + 1]
    return [f for f in findings if str(f.get("severity", "")).lower() in allowed]


def _cell(text) -> str:
    return str(text or "").replace("|", "\\|").replace("\n", " ")[:300]


def summary_markdown(target, scan, findings, counts, fail_on, failed) -> str:
    res = scan.get("result") or {}
    verdict = "Failed" if failed else "Passed"
    gate_txt = f"fail on {fail_on} and above" if fail_on in SEVERITIES else "report only"
    lines = [
        f"## Secably scan: {verdict}",
        "",
        f"Target: `{target}`  ",
        f"Scan: `{scan.get('id', '')}` ({res.get('scan_depth', scan.get('tool', ''))})  ",
        f"Gate: {gate_txt}",
        "",
        "| Critical | High | Medium | Low | Total |",
        "|---:|---:|---:|---:|---:|",
        f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} "
        f"| {len(findings)} |",
        "",
    ]
    if findings:
        lines += ["| Severity | Area | Finding | Details |", "|---|---|---|---|"]
        for f in findings[:50]:
            lines.append(
                f"| {_cell(f.get('severity')).lower()} | {_cell(f.get('source'))} "
                f"| {_cell(f.get('title') or f.get('type'))} | {_cell(f.get('description'))} |"
            )
        if len(findings) > 50:
            lines.append(f"\n{len(findings) - 50} more findings in the JSON report.")
    ports = res.get("open_ports")
    if isinstance(ports, list):
        lines += ["", f"Open ports: {len(ports)}"]
        for p in ports[:30]:
            if isinstance(p, dict):
                lines.append(f"- {p.get('port')}/{p.get('protocol', 'tcp')} "
                             f"{p.get('service', '')} {p.get('version', '')}".rstrip())
    lines += ["", "Report by [Secably](https://secably.com/?utm_source=github&utm_medium="
                  "action&utm_campaign=scan_action)", ""]
    return "\n".join(lines)


def write_output(name: str, value) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def annotate(findings: list, gated: list) -> None:
    gated_ids = {id(f) for f in gated}
    for f in findings[:20]:
        level = "error" if id(f) in gated_ids else "warning"
        title = str(f.get("title") or f.get("type") or "finding").replace("\n", " ")
        sev = str(f.get("severity", "")).lower()
        print(f"::{level} title=Secably {sev}::{title}")


def main() -> int:
    api_key = env("INPUT_API_KEY") or env("SECABLY_API_KEY")
    target = env("INPUT_TARGET")
    scan_type = env("INPUT_SCAN_TYPE", "website").lower() or "website"
    fail_on = env("INPUT_FAIL_ON", "high").lower() or "none"
    deep = env("INPUT_DEEP", "false").lower() in ("1", "true", "yes")
    base = env("INPUT_API_URL", "https://secably.com") or "https://secably.com"
    report_path = env("INPUT_REPORT_PATH", "secably-report.json") or "secably-report.json"
    try:
        max_wait = float(env("INPUT_TIMEOUT", "600") or 600)
    except ValueError:
        max_wait = 600.0

    if not api_key:
        print("::error title=Secably::api-key is empty. Add a SECABLY_API_KEY secret.")
        return 1
    if not target:
        print("::error title=Secably::target is empty.")
        return 1
    if scan_type not in TOOLS:
        print(f"::error title=Secably::scan-type must be website or port, got {scan_type}.")
        return 1
    if fail_on not in SEVERITIES + ["none"]:
        print("::error title=Secably::fail-on must be critical, high, medium, low or none.")
        return 1

    print(f"::add-mask::{api_key}")
    params = {"scan_type": "deep"} if (deep and scan_type == "website") else {}
    print(f"Starting Secably {scan_type} scan of {target}")
    try:
        scan = run_scan(base, api_key, TOOLS[scan_type], target, params, max_wait)
    except ScanError as exc:
        print(f"::error title=Secably::{exc}")
        write_output("status", "error")
        return 1

    findings = collect_findings(scan)
    counts = count_by_severity(findings)
    gated = gate(findings, fail_on)
    failed = bool(gated)

    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(scan, fh, indent=2, default=str)

    md = summary_markdown(target, scan, findings, counts, fail_on, failed)
    print(md)
    if env("INPUT_SUMMARY", "true").lower() != "false" and os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md + "\n")

    annotate(findings, gated)
    write_output("scan-id", scan.get("id", ""))
    write_output("status", "failed" if failed else "passed")
    write_output("total", len(findings))
    for sev in SEVERITIES:
        write_output(sev, counts[sev])
    write_output("report-path", report_path)

    if failed:
        print(f"::error title=Secably gate::{len(gated)} finding(s) at or above {fail_on}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
