"""Test provisioning safety with synthetic inputs and no network."""

import gzip
import hashlib
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import prepare


class ProvisionTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.base = Path(self.directory.name)
        self.archive = self.base / "fake.gz"
        self.out = self.base / "output"
        self.out.mkdir()
        self.payload = b"synthetic image"
        self.archive.write_bytes(gzip.compress(self.payload))
        self.member = {
            "path": "sample.bin",
            "bytes": len(self.payload),
            "sha256": hashlib.sha256(self.payload).hexdigest(),
        }
        self.info = {
            "url": "https://example.invalid/never",
            "bytes": self.archive.stat().st_size,
            "sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest(),
            "members": {"sample.bin": self.member},
        }

    def test_cached_archive_and_expanded_file_both_verified(self):
        with patch("prepare.download", side_effect=AssertionError):
            prepare.install(self.archive, self.info, self.out)
            result = self.out / "sample.bin"
            self.assertEqual(result.read_bytes(), self.payload)
            self.assertEqual(result.stat().st_mode & 0o777, 0o400)
            prepare.install(self.archive, self.info, self.out)
            result.chmod(0o600)
            result.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                prepare.install(self.archive, self.info, self.out)
            self.assertEqual(result.read_bytes(), b"changed")

    def test_refuses_modified_archive_and_symlink(self):
        self.archive.write_bytes(b"bad")
        with self.assertRaises(ValueError):
            prepare.install(self.archive, self.info, self.out)
        other = self.base / "other.gz"
        os.symlink(self.archive, other)
        with self.assertRaises(ValueError):
            prepare.install(other, self.info, self.out)
        self.assertFalse(list(self.out.iterdir()))

    def test_member_hash_failure_publishes_nothing(self):
        self.member["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            prepare.install(self.archive, self.info, self.out)
        self.assertFalse(list(self.out.iterdir()))

    def test_only_named_members_and_safe_destinations(self):
        path = self.base / "fake.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("sample.bin", self.payload)
            z.writestr("../escape", "not selected")
        self.info.update(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        prepare.install(path, self.info, self.out)
        self.assertFalse((self.base / "escape").exists())
        self.member["path"] = "../escape"
        with self.assertRaises(ValueError):
            prepare.install(path, self.info, self.out)
        self.member["path"] = "linked/new"
        (self.out / "linked").symlink_to(self.base)
        with self.assertRaises(ValueError):
            prepare.install(path, self.info, self.out)
        self.assertFalse((self.base / "new").exists())
