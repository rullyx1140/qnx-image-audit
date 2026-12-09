# Devpost submission draft — QNX Image Audit

Category: Developer Tooling & Host Tools

Tagline: Catch wrong-arch, missing-library, and non-QNX binaries before packaging a QNX 8.0 image.

## Description

QNX Image Audit is a dependency-free Python host tool that scans a QNX 8.0
staging tree before IFS packaging. It parses ELF metadata without executing
target binaries, verifies architecture and the `ldqnx` interpreter, resolves
`DT_NEEDED` libraries against the image and QNX SDP sysroot, surfaces
`.QNX.command.line` build provenance and `QNX_usage` sections, checks stack /
RELRO / text-relocation hardening signals, flags risky imports for review, and
emits text, JSON, SARIF, and HTML reports for CI. A compare command diffs two
release manifests, `doctor` discovers QNX SDP 8.0 host tools, and `init`
scaffolds a `qcc` Makefile plus CMake toolchain for `gcc_ntox86_64` or
`gcc_ntoaarch64le`.

## Build and run

QNX version: QNX SDP 8.0 (QNX Everywhere). Target: QEMU x86_64/aarch64 or
supported hardware for audited binaries; auditor runs on the host. Toolchain:
Python 3.9+ for the auditor, `qcc -Vgcc_ntox86_64` /
`qcc -Vgcc_ntoaarch64le` for target software.

```sh
python3 -m pip install -e .
source ~/qnx800/qnxsdp-env.sh
qnx-image-audit audit ./staging --arch aarch64 \
  --sysroot "$QNX_TARGET/aarch64le" \
  --policy examples/policy-aarch64.json
```

## Evidence of QNX use

`elf.py` detects `ldqnx`, `.QNX.command.line`, and `QNX_usage`; `audit.py`
resolves dependencies against `$QNX_TARGET/<arch>`; `scaffold.py` discovers
`QNX_HOST`/`QNX_TARGET`/`qcc`/`mkifs` and generates QNX toolchain files.

## Honest limitation

The included demo fixture is synthetic and labelled as such; it is not SDP
output. The auditor was tested with synthetic ELF fixtures and unit tests.
Real binaries should be built with QNX SDP 8.0 and audited with `--sysroot`.
