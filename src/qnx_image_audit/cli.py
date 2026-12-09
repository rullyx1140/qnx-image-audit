"""Command-line interface for qnx-image-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .audit import audit_tree, compare_manifests
from .report import dumps, render_html, render_sarif, render_text
from .scaffold import doctor, scaffold


def _load_json(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qnx-image-audit",
        description="Audit QNX 8.0 ELF artifacts and staging trees before packaging.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="audit an ELF file or staging tree")
    audit.add_argument("root")
    audit.add_argument("--sysroot", help="QNX target sysroot, e.g. $QNX_TARGET/aarch64le")
    audit.add_argument("--arch", choices=["x86_64", "aarch64"], help="required architecture")
    audit.add_argument("--policy", help="JSON policy file")
    audit.add_argument("--format", choices=["text", "json", "sarif", "html"], default="text")
    audit.add_argument("--output", "-o")
    audit.add_argument(
        "--fail-on",
        choices=["error", "warning", "never"],
        default="error",
        help="exit non-zero at this severity (default: error)",
    )

    compare = sub.add_parser("compare", help="compare two JSON manifests")
    compare.add_argument("old")
    compare.add_argument("new")
    compare.add_argument("--output", "-o")

    sub.add_parser("doctor", help="check QNX SDP 8.0 host-tool discovery")

    init = sub.add_parser("init", help="scaffold a QNX 8.0 qcc/CMake project")
    init.add_argument("destination")
    init.add_argument("--name", default="qnx-hello")
    init.add_argument("--arch", choices=["x86_64", "aarch64", "aarch64le"], default="x86_64")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "audit":
            policy = _load_json(args.policy)
            if args.arch:
                policy["arch"] = args.arch
            manifest = audit_tree(args.root, sysroot=args.sysroot, policy=policy)
            if args.format == "json":
                text = dumps(manifest)
            elif args.format == "sarif":
                text = dumps(render_sarif(manifest))
            elif args.format == "html":
                text = render_html(manifest)
            else:
                text = render_text(manifest)
            _write(text, args.output)
            summary = manifest["summary"]
            if args.fail_on == "error" and summary["errors"]:
                return 1
            if args.fail_on == "warning" and (summary["errors"] or summary["warnings"]):
                return 1
            return 0
        if args.command == "compare":
            result = compare_manifests(_load_json(args.old), _load_json(args.new))
            _write(dumps(result), args.output)
            return 0
        if args.command == "doctor":
            result = doctor()
            sys.stdout.write(dumps(result))
            return 0 if result["ready"] else 2
        if args.command == "init":
            written = scaffold(args.destination, name=args.name, arch=args.arch)
            for path in written:
                print(path)
            return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"qnx-image-audit: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
