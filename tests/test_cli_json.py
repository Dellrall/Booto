"""The JSON booto-gui reads from bin/booto: --inspect-file and --storage-status. Run: make test (needs bin/booto)."""

import base64
import hashlib
import json
import os
import subprocess
import tempfile
import unittest

BOOTO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "booto")


@unittest.skipUnless(os.access(BOOTO, os.X_OK), "bin/booto not built")
class CliJsonTest(unittest.TestCase):
    def run_booto(self, *args):
        return subprocess.run([BOOTO, *args], capture_output=True, timeout=60, check=False)

    def test_inspect_file_round_trip(self):
        out = self.run_booto("--inspect-file", BOOTO)
        self.assertEqual(out.returncode, 0, out.stderr)
        d = json.loads(out.stdout)
        with open(BOOTO, "rb") as f:
            data = f.read()
        self.assertTrue(d["format"].startswith("ELF64"))
        self.assertEqual(d["file_size"], len(data))
        self.assertEqual(d["sha256"], hashlib.sha256(data).hexdigest())  # whole file, as a scan hashes it
        self.assertEqual(base64.b64decode(d["data_b64"], validate=True), data[: d["sample_len"]])
        self.assertEqual(d["sample_len"], min(len(data), 256 * 1024))
        self.assertEqual(len(d["block_entropy"]), -(-d["sample_len"] // d["block_size"]))
        self.assertTrue(any(r["name"] == ".text" and r["exec"] for r in d["regions"]))
        self.assertEqual(d["sample_offset"], 0)
        self.assertNotEqual(d["arch"], "")
        self.assertTrue(0 < d["entry_offset"] < len(data))
        self.assertIn("libc.so.6", d["imports"])
        self.assertGreaterEqual(d["imports_total"], len(d["imports"]))

    def test_inspect_offset_pages(self):
        with open(BOOTO, "rb") as f:
            data = f.read()
        whole = json.loads(self.run_booto("--inspect-file", BOOTO).stdout)
        pages = (("4096", 4096), ("0x1000", 0x1000), (str(len(data) - 10), len(data) - 10), (str(len(data) + 1), len(data) + 1))
        for arg, off in pages:
            out = self.run_booto("--inspect-file", BOOTO, "--inspect-offset", arg)
            self.assertEqual(out.returncode, 0, out.stderr)
            d = json.loads(out.stdout)
            self.assertEqual(d["sample_offset"], off)
            self.assertEqual(base64.b64decode(d["data_b64"], validate=True), data[off : off + 256 * 1024])
            self.assertEqual((d["sha256"], d["md5"], d["hashed_len"]), ("", "", 0))
            for key in ("format", "file_size", "arch", "entry_offset", "imports"):
                self.assertEqual(d[key], whole[key], key)
            self.assertEqual([r["name"] for r in d["regions"]], [r["name"] for r in whole["regions"]])

    def test_inspect_offset_rejected(self):
        for arg in ("-1", "", " 5", "12abc", "0x", "99999999999999999999999"):
            out = self.run_booto("--inspect-file", BOOTO, "--inspect-offset", arg)
            self.assertEqual(out.returncode, 1, arg)
            self.assertEqual(out.stdout, b"", arg)
        out = self.run_booto("--inspect-offset", "0")
        self.assertEqual((out.returncode, out.stdout), (1, b""))

    def test_inspect_file_refuses_special_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "fifo")
            os.mkfifo(fifo)
            for path in (fifo, tmp, os.path.join(tmp, "missing")):
                out = self.run_booto("--inspect-file", path)
                self.assertEqual(out.returncode, 1, path)
                self.assertEqual(out.stdout, b"", path)

    def test_storage_status_schema(self):
        out = self.run_booto("--storage-status")
        self.assertEqual(out.returncode, 0, out.stderr)
        d = json.loads(out.stdout)
        self.assertEqual(set(d), {"state", "dev", "encrypted", "mount_point", "cases_dir", "can_create"})
        self.assertIn(d["state"], ("unlocked", "locked", "unavailable"))


if __name__ == "__main__":
    unittest.main()
