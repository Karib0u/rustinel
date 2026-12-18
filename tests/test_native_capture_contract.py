#!/usr/bin/env python3
"""Regression tests for native capture fixtures and path assertions."""

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location(
    "native_capture_contract", Path(__file__).with_name("native_capture_contract.py")
)
contract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contract)


@unittest.skipUnless(os.name == "posix", "requires POSIX symlinks and process paths")
class LinuxContractTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.image = self.root / "sleep"
        self.image.touch()
        self.cwd = self.root / "relative"
        self.cwd.mkdir()
        (self.cwd / "sleep").symlink_to(self.image)
        self.expected = {
            "absolute": (101, self.image, self.root),
            "relative": (102, self.image, self.cwd),
            "fork": (103, 104, Path(contract.sys.executable).resolve()),
            "executed": {
                "memfd": (105, "memfd:x", "/proc/self/fd/3"),
                "unlinked": (106, "/tmp/removed", "/proc/self/fd/4"),
                "script": (107, "/usr/bin/dash", "/tmp/probe.sh"),
            },
        }
        self.events = [
            self.event(
                101,
                Image=str(self.image),
                ExecPath=str(self.image),
                CurrentDirectory=str(self.root),
            ),
            self.event(
                102, Image=str(self.image), ExecPath="./sleep", CurrentDirectory=str(self.cwd)
            ),
            self.event(103, ParentProcessId="104", ParentImage=str(self.expected["fork"][2])),
        ]
        for name, (pid, image, exec_path) in self.expected["executed"].items():
            self.events.append(
                self.event(
                    pid,
                    Image=image,
                    ImageSource="exe_file",
                    ExecPath=exec_path,
                    ExecMemfd=name == "memfd",
                    ExecUnlinked=name != "script",
                )
            )

    @staticmethod
    def event(pid, **fields):
        return {"category": "Process", "fields": {"ProcessId": str(pid), **fields}}

    def test_resolved_images_and_invoked_paths_pass(self):
        contract.assert_linux(self.events, self.expected)

    def test_invoked_path_in_image_is_rejected(self):
        self.events[1]["fields"]["Image"] = "./sleep"
        with self.assertRaises(AssertionError):
            contract.assert_linux(self.events, self.expected)

    def test_descriptor_path_in_image_is_rejected(self):
        self.events[3]["fields"]["Image"] = "/proc/self/fd/3"
        with self.assertRaises(AssertionError):
            contract.assert_linux(self.events, self.expected)

    def test_wrong_image_is_rejected(self):
        other = self.cwd / "other"
        other.touch()
        self.events[1]["fields"]["Image"] = "./other"
        with self.assertRaises(AssertionError):
            contract.assert_linux(self.events, self.expected)

    def test_wrong_directory_is_rejected(self):
        self.events[1]["fields"]["CurrentDirectory"] = str(self.root)
        with self.assertRaises(AssertionError):
            contract.assert_linux(self.events, self.expected)

    def test_fixture_preserves_multicall_utility_name_and_symlink(self):
        multicall = self.root / "multicall"
        multicall.write_text(
            '#!/bin/sh\ncase "$0" in */sleep) exit 0;; *) exit 64;; esac\n',
            encoding="utf-8",
        )
        multicall.chmod(0o755)
        self.image.unlink()
        self.image.symlink_to(multicall)
        fixture_root = self.root / "fixture"
        fixture_root.mkdir()
        expected = {}
        with mock.patch.object(contract.shutil, "which", return_value=str(self.image)):
            contract.run_linux_cases(expected, fixture_root)
        self.assertEqual(expected["absolute"][1], multicall)
        self.assertEqual(expected["relative"][1], multicall)
        self.assertEqual((fixture_root / "relative" / "sleep").resolve(strict=True), multicall)


@unittest.skipUnless(os.name == "posix", "requires POSIX paths")
class MacosContractTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.sleep = self.root / "sleep"
        self.sleep.touch()
        self.shell = self.root / "bash"
        self.shell.touch()
        self.marker = self.root / "esf-file-marker.txt"
        self.marker.write_text("ok\n", encoding="utf-8")
        self.expected = {
            "absolute": (201, self.sleep, self.root, 200),
            "exec_parent": (203, 202, self.sleep),
            "file": self.marker,
        }
        self.events = [
            {
                "category": "Process",
                "fields": {
                    "ProcessId": "201",
                    "Image": str(self.sleep),
                    "CurrentDirectory": str(self.root),
                    "User": "root",
                    "Signed": "true",
                    "SignatureStatus": "valid",
                    "IsPlatformBinary": True,
                    "ParentProcessId": "200",
                    "ParentImage": "/usr/bin/python3",
                },
            },
            {
                "category": "Process",
                "fields": {
                    "ProcessId": "202",
                    "Image": str(self.shell),
                },
            },
            {
                "category": "Process",
                "fields": {
                    "ProcessId": "203",
                    "Image": str(self.sleep),
                    "ParentProcessId": "202",
                    "ParentImage": str(self.shell),
                },
            },
            {
                "category": "File",
                "fields": {
                    "TargetFilename": str(self.marker),
                },
            },
        ]

    def test_valid_macos_events_pass(self):
        contract.assert_macos(self.events, self.expected)

    def test_numeric_uid_user_is_rejected(self):
        self.events[0]["fields"]["User"] = "0"
        with self.assertRaises(AssertionError):
            contract.assert_macos(self.events, self.expected)

    def test_missing_signing_metadata_is_rejected(self):
        self.events[0]["fields"]["Signed"] = "false"
        with self.assertRaises(AssertionError):
            contract.assert_macos(self.events, self.expected)

    def test_missing_seeded_parent_image_is_rejected(self):
        self.events[0]["fields"]["ParentImage"] = ""
        with self.assertRaises(AssertionError):
            contract.assert_macos(self.events, self.expected)

    def test_wrong_exec_parent_image_is_rejected(self):
        self.events[2]["fields"]["ParentImage"] = str(self.sleep)
        with self.assertRaises(AssertionError):
            contract.assert_macos(self.events, self.expected)

    def test_missing_file_event_is_rejected(self):
        self.events.pop()
        with self.assertRaises(AssertionError):
            contract.assert_macos(self.events, self.expected)


if __name__ == "__main__":
    unittest.main()
