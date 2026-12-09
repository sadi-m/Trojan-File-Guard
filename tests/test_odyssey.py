from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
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
            (1, "stdin: Test.SyntheticLabel FOUND\n", "scanner error", 2),
            (1, "stdin: Heuristics.Limits.Exceeded FOUND\n", "", 2),
            (1, "stdin: Heuristics.Encrypted.Zip FOUND\n", "", 2),
            (1, "", "", 2),
            (2, clean, "", 2),
            (9, clean, "", 2),
        ]:
            with self.subTest(code=code, output=output, errors=errors):
                self.assertEqual(odyssey.classify(code, output, errors)[0], expected)

    def test_terminal_sound_is_three_pulses_and_optional(self):
        terminal = StringIO()
        pauses = []
        with patch.object(terminal, "isatty", return_value=True), patch.dict(os.environ, ODYSSEY_NO_SOUND="0"):
            odyssey.play_threat_sound(terminal, pauses.append)
        self.assertEqual(terminal.getvalue(), "\a\a\a")
        self.assertEqual(pauses, [0.16, 0.16])
        terminal = StringIO()
        odyssey.play_threat_sound(terminal, pauses.append)
        with patch.object(terminal, "isatty", return_value=True), patch.dict(os.environ, ODYSSEY_NO_SOUND="1"):
            odyssey.play_threat_sound(terminal, pauses.append)
        self.assertEqual(terminal.getvalue(), "")
        self.assertEqual(pauses, [0.16, 0.16])

    def test_sound_requested_only_for_confirmed_threat(self):
        output = StringIO()
        with patch.object(odyssey, "play_threat_sound") as sound, redirect_stdout(output):
            for result in ((0, ""), (2, "Тайм-аут"), (2, "Версия изменилась"), (1, "Test.SyntheticLabel")):
                self.assertEqual(odyssey.report(Path("example.txt"), result), result[0])
        sound.assert_called_once_with()
        self.assertNotIn("\a", output.getvalue())

    def test_only_safe_names_from_this_scan_are_reported(self):
        malicious_name = "\x1b[31mHidden"
        lines = (f"stdin: {malicious_name} FOUND\nstdin: /private/other FOUND\n"
                 "/private/path: Other.Label FOUND\nstdin: Test.Sample FOUND\nstdin: Test.Sample FOUND\n")
        self.assertEqual(odyssey.classify(1, lines, ""), (1, "Test.Sample"))
        unnamed = odyssey.classify(1, "stdin: /private/other FOUND\n", "")
        self.assertEqual(unnamed, (1, ""))
        output = StringIO()
        with patch.object(odyssey, "play_threat_sound"), redirect_stdout(output):
            odyssey.report(Path("example.txt"), unnamed)
        self.assertIn("Имя угрозы недоступно", output.getvalue())
        self.assertNotIn("/private/", output.getvalue())

    def test_engine_errors_have_safe_actions_without_raw_output(self):
        _, error = odyssey.classify(2, "Unrecognized response /private/database.txt", "")
        self.assertIn("Причина не установлена", error)
        self.assertNotIn("/private/", error)
        _, error = odyssey.classify(2, "ERROR: Virus database is too old: /private/daily.cvd", "")
        self.assertIn("FreshClam", error)
        self.assertNotIn("/private/", error)

    def test_status_rejects_missing_database(self):
        response = subprocess.CompletedProcess([], 0, "ClamAV 1.4.4\n", "")
        with patch.object(odyssey.subprocess, "run", return_value=response):
            with self.assertRaisesRegex(ValueError, "базе сигнатур"):
                odyssey.engine_status("clamscan")

    def test_persistent_state_contains_no_names_and_rejects_expired_entries(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "state.json"
            key = odyssey.version_key(Path("personal-photo.jpg"), (1, 2, 3))
            now = int(time.time())
            odyssey.save_state(path, {"a" * 64: now - odyssey.STATE_TTL - 1, key: now})
            self.assertEqual(odyssey.load_state(path), {key: now})
            self.assertNotIn("personal-photo", path.read_text(encoding="utf-8"))
            self.assertNotEqual(key, odyssey.version_key(Path("personal-photo.jpg"), (1, 2, 4)))

    def test_xdg_downloads_uses_configured_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "user-dirs.dirs"
            with patch.dict(os.environ, XDG_CONFIG_HOME=folder):
                config.write_text('XDG_DOWNLOAD_DIR="$HOME/Folder with spaces"\n', encoding="utf-8")
                self.assertEqual(odyssey.downloads_folder(), Path.home() / "Folder with spaces")
                config.write_text('XDG_DOWNLOAD_DIR="$HOME/"\n', encoding="utf-8")
                self.assertEqual(odyssey.downloads_folder(), Path.home() / "Downloads")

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
            def scanner_while_file_changes(command, **kwargs):
                fixture.write_text("New version during scan.", encoding="utf-8")
                return subprocess.CompletedProcess(command, 1, "stdin: Test.SyntheticLabel FOUND\n", "")

            with patch.object(odyssey.subprocess, "run", side_effect=scanner_while_file_changes):
                self.assertEqual(odyssey.scan_file("clamscan", fixture)[0], 2)
            link = fixture.with_name("link")
            link.symlink_to(fixture)
            self.assertEqual(odyssey.scan_file("clamscan", link)[0], 2)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.environ.get("ODYSSEY_LIVE_CLAMAV") == "1",
                         "Requires installed ClamAV and current signatures")
    def test_live_watch_recovers_offline_files_and_skips_previous_versions(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            downloads = root / "incoming"
            downloads.mkdir()
            state = root / "state"
            log = root / "watch.log"
            prior = downloads / "prior.jar"
            prior.write_text("Completed before starting the watcher.", encoding="utf-8")
            partial = downloads / "incoming.exe.part"
            partial.write_text("A harmless incomplete download.", encoding="utf-8")
            final = downloads / "incoming.exe"
            final.write_text("A harmless placeholder for the partial download.", encoding="utf-8")
            command = [sys.executable, odyssey.__file__, "watch", "--without-downloads", str(downloads)]
            env = dict(os.environ, XDG_STATE_HOME=str(state))

            def wait_for(filename, process):
                deadline = time.monotonic() + 40
                while time.monotonic() < deadline and process.poll() is None:
                    output = log.read_text(encoding="utf-8")
                    if any(line.startswith("Проверено без обнаружений") and filename in line for line in output.splitlines()):
                        return output
                    time.sleep(0.25)
                self.fail(log.read_text(encoding="utf-8"))

            with log.open("w", encoding="utf-8") as output:
                with subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT) as process:
                    try:
                        self.assertNotIn("incoming.exe", wait_for(prior.name, process))
                        partial.replace(final)
                        wait_for("incoming.exe", process)
                        cache = state / "odyssey-saadi" / "processed-v1.json"
                        deadline = time.monotonic() + 5
                        while len(odyssey.load_state(cache)) < 2 and time.monotonic() < deadline:
                            time.sleep(0.1)
                        self.assertEqual(len(odyssey.load_state(cache)), 2)
                    finally:
                        process.terminate()
            missed = downloads / "missed.jpg"
            missed.write_text("Completed while the watcher was stopped.", encoding="utf-8")
            with log.open("w", encoding="utf-8") as output:
                with subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT) as process:
                    try:
                        result = wait_for(missed.name, process)
                        self.assertNotIn("prior.jar", result)
                        self.assertNotIn("incoming.exe", result)
                    finally:
                        process.terminate()


if __name__ == "__main__":
    unittest.main()
