import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

from make_fixture import build_fixture  # noqa: E402
from qnx_image_audit.audit import audit_tree, compare_manifests  # noqa: E402
from qnx_image_audit.cli import main  # noqa: E402
from qnx_image_audit.elf import parse_elf  # noqa: E402
from qnx_image_audit.report import render_html, render_sarif  # noqa: E402
from qnx_image_audit.scaffold import scaffold  # noqa: E402


class QNXImageAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.app = self.root / "bin" / "app"
        self.app.parent.mkdir()
        self.app.write_bytes(build_fixture())
        # A placeholder file with the needed name is enough for dependency
        # resolution; the auditor indexes names and SONAMEs, not contents.
        (self.root / "lib").mkdir()
        (self.root / "lib" / "libc.so.3").write_bytes(b"placeholder\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_qnx_metadata(self):
        elf = parse_elf(self.app)
        self.assertEqual(elf.machine, "x86_64")
        self.assertEqual(elf.interpreter, "/usr/lib/ldqnx-64.so.2")
        self.assertEqual(elf.needed, ["libc.so.3"])
        self.assertIn("-Vgcc_ntox86_64", elf.qnx_command_line)
        self.assertIn("QNX_usage", elf.section_names)
        self.assertTrue(elf.looks_like_qnx)
        self.assertTrue(elf.has_relro)
        self.assertTrue(elf.bind_now)
        self.assertFalse(elf.executable_stack)

    def test_audit_resolves_dependency_and_warns_on_strcpy(self):
        manifest = audit_tree(self.root, policy={"arch": "x86_64", "require_qnx_marker": True})
        self.assertEqual(manifest["summary"]["elf_files"], 1)
        self.assertEqual(manifest["summary"]["errors"], 0)
        self.assertTrue(manifest["artifacts"][0]["dependencies"][0]["resolved"])
        self.assertIn("QNX205", [f["code"] for f in manifest["findings"]])

    def test_missing_dependency_and_wrong_arch_are_errors(self):
        (self.root / "lib" / "libc.so.3").unlink()
        manifest = audit_tree(self.root, policy={"arch": "aarch64"})
        codes = [f["code"] for f in manifest["findings"] if f["severity"] == "error"]
        self.assertIn("QNX101", codes)
        self.assertIn("QNX102", codes)
        self.assertFalse(manifest["summary"]["passed"])

    def test_executable_stack_is_error(self):
        self.app.write_bytes(build_fixture(executable_stack=True))
        manifest = audit_tree(self.root)
        self.assertIn("QNX201", [f["code"] for f in manifest["findings"]])

    def test_linux_interpreter_is_error(self):
        self.app.write_bytes(build_fixture(interpreter=b"/lib64/ld-linux-x86-64.so.2\x00"))
        manifest = audit_tree(self.root)
        self.assertIn("QNX104", [f["code"] for f in manifest["findings"]])

    def test_compare_manifests(self):
        before = audit_tree(self.root)
        self.app.write_bytes(build_fixture(needed=(b"libc.so.3", b"libm.so.2")))
        after = audit_tree(self.root)
        diff = compare_manifests(before, after)
        self.assertEqual(diff["changed"][0]["needed_added"], ["libm.so.2"])

    def test_sarif_and_html(self):
        manifest = audit_tree(self.root)
        sarif = render_sarif(manifest)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("QNX Image Audit", render_html(manifest))

    def test_cli_json_and_scaffold(self):
        output = self.root / "manifest.json"
        code = main(["audit", str(self.root), "--format", "json", "-o", str(output)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.read_text())["target"], "QNX 8.0")
        written = scaffold(self.root / "demo", name="demo", arch="aarch64")
        self.assertTrue(any(p.name == "qnx800-toolchain.cmake" for p in written))
        self.assertIn("gcc_ntoaarch64le", (self.root / "demo" / "Makefile").read_text())

    def test_module_entrypoint(self):
        result = subprocess.run(
            [sys.executable, "-m", "qnx_image_audit", "audit", str(self.root)],
            cwd=ROOT,
            env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"},
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Result: PASS", result.stdout)


if __name__ == "__main__":
    unittest.main()
