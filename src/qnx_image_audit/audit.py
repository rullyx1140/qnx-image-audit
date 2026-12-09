"""Release-gate checks for a QNX 8.0 staging tree or extracted image."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from .elf import ELFError, QNX_8_MACHINES, is_elf, parse_elf

TOOL_NAME = "qnx-image-audit"
TOOL_VERSION = "0.1.0"

DANGEROUS_IMPORTS = {
    "gets": "unbounded input",
    "strcpy": "unbounded copy",
    "strcat": "unbounded concatenation",
    "sprintf": "unbounded formatting",
    "vsprintf": "unbounded formatting",
    "system": "shell command execution",
    "popen": "shell command execution",
}
ABSOLUTE_PATH_RE = re.compile(r"(?:^|[\s=:])(/(?:home|Users|tmp|var|opt)/[^\s]+)")


def _finding(severity: str, code: str, path: str, message: str) -> dict[str, str]:
    return {"severity": severity, "code": code, "path": path, "message": message}


def _display(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _iter_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in {".git", "__pycache__"})
        for filename in sorted(filenames):
            yield Path(dirpath) / filename


def _library_index(roots: list[Path]) -> dict[str, list[Path]]:
    index: dict[str, list[Path]] = defaultdict(list)
    for root in roots:
        if not root.exists():
            continue
        for path in _iter_files(root):
            # Index by file name; versioned QNX libraries are normally found
            # through their SONAME, which is also checked after parsing.
            index[path.name].append(path)
    return index


def _resolve_needed(
    needed: str,
    owner: Path,
    owner_display: str,
    index: dict[str, list[Path]],
    search_roots: list[Path],
    rpath: str | None,
    runpath: str | None,
) -> Path | None:
    candidates: list[Path] = []
    for value in (runpath, rpath):
        if not value:
            continue
        for entry in value.split(":"):
            if not entry:
                continue
            expanded = entry.replace("$ORIGIN", str(owner.parent)).replace("${ORIGIN}", str(owner.parent))
            candidates.append(Path(expanded) / needed)
    candidates.append(owner.parent / needed)
    for root in search_roots:
        candidates.extend(
            [
                root / needed,
                root / "lib" / needed,
                root / "usr" / "lib" / needed,
                root / "lib64" / needed,
                root / "usr" / "lib64" / needed,
            ]
        )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    matches = index.get(needed, [])
    return matches[0] if matches else None


def audit_tree(
    root: str | Path,
    *,
    sysroot: str | Path | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Audit one ELF file or every ELF file below *root*.

    ``sysroot`` is typically ``$QNX_TARGET/aarch64le`` or
    ``$QNX_TARGET/x86_64``.  It is used only to resolve DT_NEEDED entries;
    files in the sysroot are not added to the release manifest.
    """

    root_path = Path(root).expanduser().resolve()
    if not root_path.exists():
        raise FileNotFoundError(root_path)
    sysroot_path = Path(sysroot).expanduser().resolve() if sysroot else None
    policy = policy or {}

    files = list(_iter_files(root_path))
    search_roots = [root_path if root_path.is_dir() else root_path.parent]
    if sysroot_path:
        search_roots.append(sysroot_path)
    index = _library_index(search_roots)

    artifacts: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []
    parsed_by_path: dict[Path, Any] = {}
    soname_owners: dict[str, list[str]] = defaultdict(list)
    non_elf = 0

    for path in files:
        if not is_elf(path):
            non_elf += 1
            continue
        display = _display(path, root_path if root_path.is_dir() else root_path.parent)
        try:
            elf = parse_elf(path)
        except (ELFError, OSError) as exc:
            findings.append(_finding("error", "QNX001", display, f"cannot parse ELF: {exc}"))
            continue
        parsed_by_path[path] = elf
        if elf.soname:
            soname_owners[elf.soname].append(display)
            index.setdefault(elf.soname, [])
            if path not in index[elf.soname]:
                index[elf.soname].append(path)

    for path, elf in parsed_by_path.items():
        display = _display(path, root_path if root_path.is_dir() else root_path.parent)
        summary = elf.summary(display)
        dependencies: list[dict[str, Any]] = []
        for needed in elf.needed:
            resolved = _resolve_needed(
                needed, path, display, index, search_roots, elf.rpath, elf.runpath
            )
            dependencies.append(
                {
                    "name": needed,
                    "resolved": bool(resolved),
                    "resolved_path": (
                        _display(resolved, root_path if root_path.is_dir() else root_path.parent)
                        if resolved and root_path in resolved.parents
                        else (str(resolved) if resolved else None)
                    ),
                }
            )
            if not resolved and policy.get("require_resolved_dependencies", True):
                findings.append(
                    _finding(
                        "error",
                        "QNX101",
                        display,
                        f"DT_NEEDED {needed!r} was not found in the image or sysroot",
                    )
                )
        summary["dependencies"] = dependencies
        artifacts.append(summary)

        expected_arch = policy.get("arch")
        if expected_arch and elf.machine != expected_arch:
            findings.append(
                _finding(
                    "error",
                    "QNX102",
                    display,
                    f"architecture is {elf.machine}, policy requires {expected_arch}",
                )
            )
        if elf.machine not in QNX_8_MACHINES:
            findings.append(
                _finding(
                    "warning",
                    "QNX103",
                    display,
                    f"{elf.machine} is not a usual QNX 8.0 target (x86_64/aarch64)",
                )
            )
        if elf.interpreter and "ldqnx" not in elf.interpreter:
            findings.append(
                _finding(
                    "error",
                    "QNX104",
                    display,
                    f"interpreter {elf.interpreter!r} is not the QNX ldqnx runtime linker",
                )
            )
        if policy.get("require_qnx_marker") and not elf.looks_like_qnx:
            findings.append(
                _finding(
                    "error",
                    "QNX105",
                    display,
                    "no QNX marker found (ldqnx interpreter or .QNX/QNX_ section)",
                )
            )
        if policy.get("require_qnx_command_line") and not elf.qnx_command_line:
            findings.append(
                _finding(
                    "warning",
                    "QNX106",
                    display,
                    "no .QNX.command.line section; build provenance is unavailable",
                )
            )
        if elf.executable_stack:
            findings.append(
                _finding("error", "QNX201", display, "GNU_STACK is executable")
            )
        if elf.text_relocations:
            findings.append(
                _finding("warning", "QNX202", display, "DT_TEXTREL is present")
            )
        if policy.get("require_pie") and elf.type_name == "executable" and not elf.is_pie:
            findings.append(_finding("warning", "QNX203", display, "executable is not PIE"))
        if policy.get("require_full_relro") and elf.needed and not (elf.has_relro and elf.bind_now):
            findings.append(
                _finding("warning", "QNX204", display, "full RELRO (RELRO + BIND_NOW) is not enabled")
            )
        for symbol in elf.symbols:
            if symbol in DANGEROUS_IMPORTS:
                findings.append(
                    _finding(
                        "warning",
                        "QNX205",
                        display,
                        f"imports {symbol} ({DANGEROUS_IMPORTS[symbol]}); review call sites",
                    )
                )
        joined_command = " ".join(elf.qnx_command_line)
        leaked = sorted(set(ABSOLUTE_PATH_RE.findall(joined_command)))
        if leaked:
            findings.append(
                _finding(
                    "warning",
                    "QNX301",
                    display,
                    "build command embeds host path(s): " + ", ".join(leaked[:3]),
                )
            )
        for pattern in policy.get("forbidden_needed", []):
            for needed in elf.needed:
                if fnmatch.fnmatch(needed, pattern):
                    findings.append(
                        _finding(
                            "error",
                            "QNX401",
                            display,
                            f"forbidden dependency {needed!r} matches {pattern!r}",
                        )
                    )
        max_size = policy.get("max_file_size")
        if max_size and len(elf.data) > int(max_size):
            findings.append(
                _finding(
                    "warning",
                    "QNX402",
                    display,
                    f"file is {len(elf.data)} bytes, policy limit is {max_size}",
                )
            )

    for soname, owners in sorted(soname_owners.items()):
        if len(owners) > 1:
            findings.append(
                _finding(
                    "warning",
                    "QNX107",
                    owners[0],
                    f"SONAME {soname!r} is provided by multiple files: {', '.join(owners)}",
                )
            )

    artifacts.sort(key=lambda item: item["path"])
    findings.sort(key=lambda item: (item["path"], item["code"], item["message"]))
    severities = Counter(item["severity"] for item in findings)
    architectures = Counter(item["elf"]["machine"] for item in artifacts)
    manifest = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "target": "QNX 8.0",
        "root": str(root_path),
        "sysroot": str(sysroot_path) if sysroot_path else None,
        "summary": {
            "files_seen": len(files),
            "elf_files": len(artifacts),
            "non_elf_files": non_elf,
            "architectures": dict(sorted(architectures.items())),
            "errors": severities.get("error", 0),
            "warnings": severities.get("warning", 0),
            "passed": severities.get("error", 0) == 0,
        },
        "artifacts": artifacts,
        "findings": findings,
    }
    manifest["manifest_sha256"] = hashlib.sha256(
        json.dumps(
            {"artifacts": artifacts, "findings": findings},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    return manifest


def compare_manifests(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    def by_path(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {item["path"]: item for item in manifest.get("artifacts", [])}

    old_map, new_map = by_path(old), by_path(new)
    changed: list[dict[str, Any]] = []
    for path in sorted(old_map.keys() & new_map.keys()):
        before, after = old_map[path], new_map[path]
        if before.get("sha256") == after.get("sha256"):
            continue
        changed.append(
            {
                "path": path,
                "size_before": before.get("size"),
                "size_after": after.get("size"),
                "needed_added": sorted(
                    set(after["elf"].get("needed", [])) - set(before["elf"].get("needed", []))
                ),
                "needed_removed": sorted(
                    set(before["elf"].get("needed", [])) - set(after["elf"].get("needed", []))
                ),
                "arch_before": before["elf"].get("machine"),
                "arch_after": after["elf"].get("machine"),
            }
        )
    return {
        "added": sorted(new_map.keys() - old_map.keys()),
        "removed": sorted(old_map.keys() - new_map.keys()),
        "changed": changed,
        "unchanged": sorted(
            path
            for path in old_map.keys() & new_map.keys()
            if old_map[path].get("sha256") == new_map[path].get("sha256")
        ),
    }
