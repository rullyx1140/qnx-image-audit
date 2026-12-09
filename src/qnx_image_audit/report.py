"""Human, SARIF, and HTML renderers for audit manifests."""

from __future__ import annotations

import html
import json
from typing import Any


def render_text(manifest: dict[str, Any]) -> str:
    summary = manifest["summary"]
    lines = [
        "QNX Image Audit",
        f"Target: {manifest['target']}  Root: {manifest['root']}",
        (
            f"ELF files: {summary['elf_files']}  Architectures: "
            f"{summary['architectures'] or '{}'}  Errors: {summary['errors']}  "
            f"Warnings: {summary['warnings']}"
        ),
        f"Result: {'PASS' if summary['passed'] else 'FAIL'}",
        "",
        "Artifacts:",
    ]
    for item in manifest["artifacts"]:
        elf = item["elf"]
        needed = ", ".join(elf["needed"]) or "none"
        lines.append(
            f"  {item['path']}  {elf['machine']}  {elf['type']}  "
            f"interp={elf['interpreter'] or '-'}  needed=[{needed}]"
        )
        if elf["qnx_command_line"]:
            lines.append("    .QNX.command.line: " + " ".join(elf["qnx_command_line"]))
    if manifest["findings"]:
        lines.extend(["", "Findings:"])
        for finding in manifest["findings"]:
            lines.append(
                f"  [{finding['severity'].upper()}] {finding['code']} "
                f"{finding['path']}: {finding['message']}"
            )
    lines.extend(["", f"Manifest SHA-256: {manifest['manifest_sha256']}"])
    return "\n".join(lines) + "\n"


def render_sarif(manifest: dict[str, Any]) -> dict[str, Any]:
    rules = []
    seen: set[str] = set()
    for finding in manifest["findings"]:
        if finding["code"] in seen:
            continue
        seen.add(finding["code"])
        rules.append(
            {
                "id": finding["code"],
                "name": finding["code"],
                "shortDescription": {"text": finding["message"]},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": manifest["tool"],
                        "version": manifest["version"],
                        "informationUri": "https://qnx.devpost.com/rules",
                        "rules": rules,
                    }
                },
                "results": [
                    {
                        "ruleId": finding["code"],
                        "level": "error" if finding["severity"] == "error" else "warning",
                        "message": {"text": finding["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": finding["path"]}
                                }
                            }
                        ],
                    }
                    for finding in manifest["findings"]
                ],
            }
        ],
    }


def render_html(manifest: dict[str, Any]) -> str:
    summary = manifest["summary"]
    artifact_rows = "".join(
        "<tr>"
        f"<td>{html.escape(item['path'])}</td>"
        f"<td>{html.escape(item['elf']['machine'])}</td>"
        f"<td>{html.escape(item['elf']['interpreter'] or '-')}</td>"
        f"<td>{html.escape(', '.join(item['elf']['needed']) or 'none')}</td>"
        f"<td><code>{html.escape(' '.join(item['elf']['qnx_command_line']))}</code></td>"
        "</tr>"
        for item in manifest["artifacts"]
    )
    finding_rows = "".join(
        "<tr>"
        f"<td>{html.escape(f['severity'])}</td><td>{html.escape(f['code'])}</td>"
        f"<td>{html.escape(f['path'])}</td><td>{html.escape(f['message'])}</td></tr>"
        for f in manifest["findings"]
    ) or '<tr><td colspan="4">No findings.</td></tr>'
    status = "PASS" if summary["passed"] else "FAIL"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>QNX Image Audit</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#0b1020;color:#e8ecf8}}
table{{border-collapse:collapse;width:100%;margin:1rem 0;background:#141b33}}
th,td{{border:1px solid #33406b;padding:.55rem;text-align:left;vertical-align:top}}
code{{white-space:pre-wrap}}.pass{{color:#62e6a8}}.fail{{color:#ff7b7b}}
</style></head><body>
<h1>QNX Image Audit</h1>
<p>QNX 8.0 staging-tree release gate. Result:
<strong class="{status.lower()}">{status}</strong> —
{summary['elf_files']} ELF files, {summary['errors']} errors,
{summary['warnings']} warnings.</p>
<h2>Artifacts</h2>
<table><tr><th>Path</th><th>Arch</th><th>Interpreter</th><th>DT_NEEDED</th>
<th>.QNX.command.line</th></tr>{artifact_rows}</table>
<h2>Findings</h2>
<table><tr><th>Severity</th><th>Code</th><th>Path</th><th>Message</th></tr>
{finding_rows}</table>
<p>Manifest SHA-256: <code>{manifest['manifest_sha256']}</code></p>
</body></html>
"""


def dumps(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True) + "\n"
