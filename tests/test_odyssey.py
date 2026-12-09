import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import odyssey


class ClamAVResults(unittest.TestCase):
    def test_scanner_contract(self):
        clean = "stdin: OK\nScanned files: 1\nInfected files: 0\n"
        for code, output, errors, expected in [
            (0, clean, "", 0),
            (0, clean.replace("files: 1", "files: 2"), "", 0),
            (0, "", "", 2),
            (0, clean, "read error", 2),
            (0, clean + "WARNING: skipped", "", 2),
            (1, "stdin: Test.SyntheticLabel FOUND\n", "", 1),
            (1, "stdin: Heuristics.Limits.Exceeded FOUND\n", "", 2),
            (1, "stdin: Heuristics.Encrypted.Zip FOUND\n", "", 2),
            (1, "", "", 2),
            (2, clean, "", 2),
            (9, clean, "", 2),
        ]:
            with self.subTest(code=code, output=output, errors=errors):
                self.assertEqual(odyssey.classify(code, output, errors)[0], expected)

    def test_status_rejects_missing_database(self):
        response = subprocess.CompletedProcess([], 0, "ClamAV 1.4.4\n", "")
        with patch.object(odyssey.subprocess, "run", return_value=response):
            with self.assertRaisesRegex(ValueError, "signature database"):
                odyssey.engine_status("clamscan")

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "Requires POSIX file descriptors")
    def test_open_file_and_verify_it_with_mock_engine(self):
        with tempfile.TemporaryDirectory() as folder:
            fixture = Path(folder).resolve() / "harmless photo.txt"
            fixture.write_text("Harmless text.", encoding="utf-8")

            def fake_engine(command, **kwargs):
                self.assertEqual(command[-1], "-")
                self.assertEqual(kwargs["stdin"].read(), b"Harmless text.")
                return subprocess.CompletedProcess(command, 0, "stdin: OK\nScanned files: 1\n", "")

            with patch.object(odyssey.subprocess, "run", side_effect=fake_engine):
                self.assertEqual(odyssey.scan_file("clamscan", fixture), (0, ""))
                self.assertEqual(fixture.read_text(encoding="utf-8"), "Harmless text.")
            link = fixture.with_name("link")
            link.symlink_to(fixture)
            self.assertEqual(odyssey.scan_file("clamscan", link)[0], 2)


if __name__ == "__main__":
    unittest.main()
