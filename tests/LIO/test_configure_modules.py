"""Both target configurators without the private harnesses' modules.

tests/LIO/configure.py and tests/TGT/configure.py run in a disposable Linux VM beside the files a
harness stages with them. Only the private harnesses stage storage_fault and high_capacity_fixture,
and the public tree has neither. Without them the public operations must work unchanged, a private
operation must stop with one line naming the missing module before anything on disk changes, and
removing an export whose fault filesystem is mounted must still complete. No VM, root, rtslib or
tgt is needed: rtslib_fb is a stand-in, the other imports are the public modules beside each file.
"""
import ast
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
PRIVATE = ("storage_fault", "high_capacity_fixture")
NONCE = "01234567-89ab-cdef-0123-456789abcdef"
RTSLIB = ("RTSRoot", "FabricModule", "FileIOStorageObject", "LUN", "MappedLUN", "NetworkPortal",
          "NodeACL", "Target", "TPG")
CONFIGURATORS = {
    "lio": dict(path=ROOT / "tests/LIO/configure.py", name="iscsi-fskit-lio-0123456789ab",
                faults=("setup-fault-4kn", "setup-fault-512", "setup-payload-4kn", "setup-payload-large-512"),
                public=("setup", "setup-sparse", "setup-filesystem", "setup-geometry", "status", "remove")),
    "tgt": dict(path=ROOT / "tests/TGT/configure.py", name="iscsi-fskit-tgt-0123456789ab",
                faults=("setup-fault-4kn",),
                public=("setup", "setup-geometry", "setup-named-4kn", "status", "remove")),
}
# The directories a harness stages each configurator's public imports from (scripts/test-lio.py).
IMPORTS = [str(ROOT / "tests/LIO"), str(ROOT / "tests/TGT")]


class TouchedDisk(Exception):
    """Raised by the stand-in for the first filesystem access of main()."""


def absent(**present):
    """sys.modules entries that make both private modules unimportable, unless given in `present`."""
    rtslib = types.ModuleType("rtslib_fb")
    for name in RTSLIB:
        setattr(rtslib, name, mock.MagicMock(name=name))
    return {"rtslib_fb": rtslib, **{name: present.get(name) for name in PRIVATE}}


def load(kind, **present):
    with mock.patch.dict(sys.modules, absent(**present)), mock.patch.object(sys, "path", IMPORTS + sys.path):
        spec = importlib.util.spec_from_file_location(kind + "_configure_under_test", CONFIGURATORS[kind]["path"])
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


def arguments(kind, action):
    extra = ["mounted-write"] if action in CONFIGURATORS[kind]["faults"] else []
    if action in ("status", "remove"):
        return [action, CONFIGURATORS[kind]["name"], NONCE]
    return [action, CONFIGURATORS[kind]["name"], NONCE, "None", "no", "4096", "0" * 64, *extra]


def run_main(module, kind, action, **present):
    """main() as root with `action`, stopped at its first filesystem access."""
    touched = mock.Mock(side_effect=TouchedDisk)
    with mock.patch.dict(sys.modules, absent(**present)), \
            mock.patch.object(sys, "argv", ["configure.py", *arguments(kind, action)]), \
            mock.patch.object(module.os, "geteuid", return_value=0), \
            mock.patch.object(Path, "is_dir", touched), mock.patch.object(Path, "exists", touched), \
            mock.patch.object(Path, "mkdir", touched):
        module.main()


def private_operations(kind):
    return [(action, "storage_fault") for action in CONFIGURATORS[kind]["faults"]] + \
        [("setup-high-4kn", "high_capacity_fixture")]


class MissingPrivateModules(unittest.TestCase):
    def setUp(self):
        self.configurators = {kind: load(kind) for kind in CONFIGURATORS}

    def test_neither_file_imports_a_private_module_outside_its_guard(self):
        for kind, details in CONFIGURATORS.items():
            tree = ast.parse(details["path"].read_text())
            imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
            imported |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
            main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
            calls = {ast.unparse(node) for node in ast.walk(main) if isinstance(node, ast.Call)}
            with self.subTest(kind=kind):
                self.assertFalse(imported & set(PRIVATE))
                self.assertIn("guest_module('storage_fault', action)", calls)
                self.assertIn("guest_module('high_capacity_fixture', action)", calls)
                # The remove action's cleanup goes through the guarded unmount only.
                self.assertIn("unmount_fault_fs(base)", calls)
                self.assertNotIn("storage_fault.unmount(base)", calls)

    def test_a_private_operation_stops_with_one_line_naming_its_module(self):
        for kind, module in self.configurators.items():
            for action, missing in private_operations(kind):
                with self.subTest(kind=kind, action=action), self.assertRaises(SystemExit) as stopped:
                    run_main(module, kind, action)
                message = stopped.exception.code
                self.assertIsInstance(message, str)
                self.assertNotIn("\n", message)
                self.assertIn(missing, message)
                self.assertIn(action, message)

    def test_public_operations_do_not_need_the_private_modules(self):
        for kind, module in self.configurators.items():
            for action in CONFIGURATORS[kind]["public"]:
                with self.subTest(kind=kind, action=action), self.assertRaises(TouchedDisk):
                    run_main(module, kind, action)

    def test_present_modules_are_used_as_before(self):
        for kind in CONFIGURATORS:
            stubs = {name: types.ModuleType(name) for name in PRIVATE}
            module = load(kind, **stubs)
            for action, needed in private_operations(kind):
                with self.subTest(kind=kind, action=action), mock.patch.dict(sys.modules, absent(**stubs)):
                    self.assertIs(module.guest_module(needed, action), stubs[needed])
                with self.subTest(kind=kind, action=action), self.assertRaises(TouchedDisk):
                    run_main(module, kind, action, **stubs)
            stubs["storage_fault"].unmount = mock.Mock()
            base = Path("/var/tmp") / CONFIGURATORS[kind]["name"]
            with self.subTest(kind=kind), mock.patch.dict(sys.modules, absent(**stubs)), \
                    mock.patch.object(module.subprocess, "run") as run, \
                    mock.patch.object(module.subprocess, "check_output") as check_output:
                module.unmount_fault_fs(base)
            stubs["storage_fault"].unmount.assert_called_once_with(base)
            run.assert_not_called()
            check_output.assert_not_called()

    def test_a_module_that_fails_inside_is_not_taken_for_a_missing_one(self):
        for kind, module in self.configurators.items():
            failure = ModuleNotFoundError("No module named 'fusepy'", name="fusepy")
            with self.subTest(kind=kind), mock.patch.object(module.importlib, "import_module", side_effect=failure), \
                    self.assertRaises(ModuleNotFoundError):
                module.guest_module("storage_fault", "setup-fault-4kn")

    def test_the_fault_filesystem_is_unmounted_without_storage_fault(self):
        for kind, module in self.configurators.items():
            for source in ("kurazuna-storage-fault\n", "/dev/vda1\n"):
                with self.subTest(kind=kind, source=source), tempfile.TemporaryDirectory() as scratch, \
                        mock.patch.dict(sys.modules, absent()), \
                        mock.patch.object(module.subprocess, "run") as run, \
                        mock.patch.object(module.subprocess, "check_output", return_value=source) as check_output:
                    base = Path(scratch)
                    mountpoint = base / "fault-fs"
                    mountpoint.mkdir()
                    if source.startswith("kurazuna"):
                        module.unmount_fault_fs(base)
                        run.assert_called_once_with(["umount", "--", mountpoint], check=True)
                        self.assertFalse(mountpoint.exists())
                    else:
                        # Never unmount a filesystem the fault fixture did not mount.
                        with self.assertRaises(AssertionError):
                            module.unmount_fault_fs(base)
                        run.assert_not_called()
                        self.assertTrue(mountpoint.is_dir())
                    check_output.assert_called_once_with(
                        ["findmnt", "-n", "-M", mountpoint, "-o", "SOURCE"], text=True)

    def test_the_refusal_reaches_stderr_as_one_line_without_a_traceback(self):
        program = ("import os, runpy, sys\n"
                   "for name in " + repr(PRIVATE) + ": sys.modules[name] = None\n"
                   "os.geteuid = lambda: 0\n"
                   "sys.argv = sys.argv[1:]\n"
                   "runpy.run_path(sys.argv[0], run_name='__main__')\n")
        with tempfile.TemporaryDirectory() as scratch:
            (Path(scratch) / "rtslib_fb.py").write_text("".join(name + " = None\n" for name in RTSLIB))
            environment = {"PATH": "/usr/bin:/bin", "PYTHONPATH": ":".join([scratch, *IMPORTS])}
            for kind, details in CONFIGURATORS.items():
                for action, missing in private_operations(kind):
                    with self.subTest(kind=kind, action=action):
                        result = subprocess.run(
                            [sys.executable, "-B", "-c", program, str(details["path"]), *arguments(kind, action)],
                            cwd=scratch, env=environment, capture_output=True, text=True, timeout=30)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertEqual(result.stdout, "")
                        self.assertEqual(result.stderr.count("\n"), 1, result.stderr)
                        self.assertNotIn("Traceback", result.stderr)
                        self.assertIn(missing, result.stderr)


if __name__ == "__main__":
    unittest.main()
