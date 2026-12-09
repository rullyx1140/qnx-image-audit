# QNX Image Audit

**A host-side release gate for QNX 8.0 ELF artifacts and staging trees.**

QNX Image Audit scans a directory before it is packaged into an IFS image or
shipped to a target. It answers the questions that are painful to check by
hand across dozens of binaries:

- Is every ELF built for the intended QNX 8.0 architecture (`x86_64` or
  `aarch64`)?
- Does each executable use the QNX `ldqnx` runtime linker instead of a Linux
  interpreter accidentally copied into the image?
- Can every `DT_NEEDED` library be resolved in the staging tree or the QNX
  SDP sysroot?
- What compiler arguments were recorded in `.QNX.command.line`?
- Are `QNX_usage` / `.QNX.*` sections present?
- Is the stack executable, are text relocations present, and are RELRO /
  BIND_NOW / stack-canary / fortify symbols visible?
- Which risky imports (`strcpy`, `system`, …) deserve a call-site review?
- Did a new build add, remove, or change artifacts and dependencies?

The tool is pure Python 3.9+ with no runtime dependencies. It parses ELF
metadata only; it never executes or loads the audited binaries.

## Evidence of QNX 8.0 use

This is a **Developer Tooling & Host Tools** project for the QNX Global
Hackathon. The QNX-specific logic is in:

- `src/qnx_image_audit/elf.py` — detects the `ldqnx` interpreter,
  `.QNX.command.line`, and `QNX_usage` sections; maps QNX 8.0 target
  architectures.
- `src/qnx_image_audit/audit.py` — resolves `DT_NEEDED` against a staging
  tree and a QNX SDP sysroot (`$QNX_TARGET/<arch>`), and applies release
  policy.
- `src/qnx_image_audit/scaffold.py` — `doctor` discovers `QNX_HOST`,
  `QNX_TARGET`, `qcc`, `nto*-readelf`, `mkifs`, and `mkqnximage`; `init`
  generates a `qcc -Vgcc_ntox86_64` / `qcc -Vgcc_ntoaarch64le` Makefile and
  CMake toolchain.
- `tools/make_fixture.py` — generates a clearly labelled synthetic ELF
  fixture containing QNX metadata for tests and the demo. It is **not** a
  QNX binary and was not produced by QNX SDP.

## Build and run instructions

- **QNX version:** QNX SDP 8.0 (QNX Everywhere) for building target software.
- **Target:** QEMU `x86_64` or `aarch64`, or supported QNX hardware. The
  auditor itself runs on the Linux/macOS/Windows host.
- **Toolchain:** `qcc -Vgcc_ntox86_64` or `qcc -Vgcc_ntoaarch64le` for target
  binaries; Python 3.9+ for this host tool.

Install from a clone:

```sh
git clone <this-repository>
cd qnx-image-audit
python3 -m pip install -e .
qnx-image-audit doctor
```

Audit a staging tree against the SDP sysroot:

```sh
source ~/qnx800/qnxsdp-env.sh
qnx-image-audit audit ./staging \
  --arch aarch64 \
  --sysroot "$QNX_TARGET/aarch64le" \
  --policy examples/policy-aarch64.json
```

Write machine-readable outputs for CI:

```sh
qnx-image-audit audit ./staging --format json  -o manifest.json
qnx-image-audit audit ./staging --format sarif -o results.sarif
qnx-image-audit audit ./staging --format html  -o report.html
qnx-image-audit compare old-manifest.json manifest.json
```

Scaffold a small QNX application and audit its build output:

```sh
qnx-image-audit init ./qnx-hello --name qnx-hello --arch x86_64
source ~/qnx800/qnxsdp-env.sh
make -C qnx-hello
qnx-image-audit audit qnx-hello --arch x86_64 \
  --sysroot "$QNX_TARGET/x86_64" --policy qnx-hello/policy.json
```

## Demo without QNX SDP

The repository includes a synthetic fixture generator so reviewers can run
the tool immediately. The fixture is labelled synthetic in the generator and
must not be presented as SDP output:

```sh
python3 tools/make_fixture.py /tmp/qnx-demo/bin/app
mkdir -p /tmp/qnx-demo/lib && touch /tmp/qnx-demo/lib/libc.so.3
PYTHONPATH=src python3 -m qnx_image_audit audit /tmp/qnx-demo \
  --arch x86_64 --policy examples/policy-x86_64.json
```

Expected result: one `x86_64` artifact, `ldqnx-64.so.2` interpreter,
resolved `libc.so.3`, visible `.QNX.command.line`, and a warning for the
fixture's deliberate `strcpy` import.

## Policy

Policies are JSON. Example:

```json
{
  "arch": "aarch64",
  "require_qnx_marker": true,
  "require_qnx_command_line": true,
  "require_resolved_dependencies": true,
  "require_pie": false,
  "require_full_relro": false,
  "forbidden_needed": ["libdebug*.so*"],
  "max_file_size": 10485760
}
```

Exit code is non-zero when an error is found (`--fail-on warning` also fails
on warnings), so the audit can gate CI before `mkifs` packaging.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## Limitations

- Static metadata only: a clean audit does not prove runtime correctness on
  QNX hardware or QEMU.
- Dependency resolution is by file name/SONAME and common sysroot layouts; it
  does not emulate the full `ldqnx` search order.
- Risky-import warnings are review prompts, not vulnerability findings.
- The demo fixture is synthetic. Real target binaries should be built with
  QNX SDP 8.0 `qcc` and audited with `--sysroot`.

## License

MIT. See [LICENSE](LICENSE).
