from pathlib import Path
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

import observe


class ObservationTests(unittest.TestCase):
    def test_proc_stat_with_unusual_process_name(self):
        fields = ["S", "42"] + ["0"] * 17 + ["900"]
        record = "127 (name with ) parens)) " + " ".join(fields)
        self.assertEqual(observe.parse_proc_stat(record), (127, (42, 900, "name with ) parens)", "S", 0)))

    def test_tree_checks_parent_birth_and_follows_grandchildren(self):
        table = {
            10: (1, 100, "root", "S", 0),
            11: (10, 104, "child", "S", 0),
            12: (11, 105, "grandchild", "S", 0),
            13: (10, 99, "stale", "S", 0),
            14: (9, 110, "unrelated", "S", 0),
        }
        self.assertEqual(list(observe.descendants(table, 10)), [((11, 104), 10, "child"), ((12, 105), 11, "grandchild")])

    def test_xdg_snapshot_reports_changes_without_reading_content(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "autostart"
            self.assertEqual(observe.startup_snapshot(path), {})
            path.mkdir()
            write = path / "example.desktop"
            write.write_text("Harmless placeholder", encoding="utf-8")
            (path / "ignore.txt").write_text("Irrelevant", encoding="utf-8")
            before = observe.startup_snapshot(path)
            write.write_text("Harmless placeholder updated", encoding="utf-8")
            transient = path / "new.desktop"
            transient.touch()
            after = observe.startup_snapshot(path)
            self.assertEqual(list(observe.changes(before, after)), [("changed", "example.desktop"), ("added", "new.desktop")])
            transient.unlink()
            self.assertEqual(list(observe.changes(after, observe.startup_snapshot(path))), [("removed", "new.desktop")])

    def test_cpu_threshold_requires_three_intervals_and_limits_repetition(self):
        reading = observe.CpuReading()
        alerts = []
        for second in range(65):
            reading, alert = observe.measure_cpu(reading, second * 2.0, second)
            if alert is not None:
                alerts.append((second, alert))
        self.assertEqual(alerts, [(3, 200.0), (63, 200.0)])

    def test_cpu_gap_resets_streak(self):
        previous = observe.CpuReading(total=10, time=10, streak=2)
        missing, warning = observe.measure_cpu(previous, None, 11)
        self.assertTrue(missing.unavailable)
        self.assertIsNone(warning)
        baseline, warning = observe.measure_cpu(missing, 15, 12)
        self.assertEqual(baseline.streak, 0)
        self.assertIsNone(warning)
        reset, _ = observe.measure_cpu(baseline, 1, 13)
        self.assertTrue(reset.unavailable)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Requires Linux /proc")
    def test_live_child(self):
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"]) as child:
            try:
                snapshot = observe.processes()
                children = list(observe.descendants(snapshot, os.getpid()))
                self.assertTrue(any(identity[0] == child.pid and parent == os.getpid() for identity, parent, _ in children))
                self.assertIsInstance(snapshot[child.pid][4], int)
            finally:
                child.terminate()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Requires Linux /proc")
    def test_live_observer_stays_running_and_stops_cleanly(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder)
            startup = config / "autostart"
            startup.mkdir()
            log = config / "output.txt"
            command = [sys.executable, observe.__file__, "--pid", str(os.getpid()), "--interval", "0.25"]

            def wait_for(text):
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    output = log.read_text(encoding="utf-8")
                    if text in output:
                        return
                    if observer.poll() is not None:
                        break
                    time.sleep(0.1)
                self.fail(f"Missing {text!r} in the observer output: {output}")

            with log.open("w", encoding="utf-8") as output:
                observer = subprocess.Popen(command, env=dict(os.environ, XDG_CONFIG_HOME=folder),
                                            stdout=output, stderr=subprocess.STDOUT)
                try:
                    wait_for("Для остановки нажмите Ctrl+C.")
                    time.sleep(0.5)
                    (startup / "demo.desktop").write_text("Harmless placeholder", encoding="utf-8")
                    with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"]) as child:
                        try:
                            wait_for(f"Замечен дочерний процесс PID {child.pid}")
                            wait_for("Автозапуск XDG — запись добавлена: 'demo.desktop'")
                        finally:
                            child.terminate()
                    observer.send_signal(signal.SIGINT)
                    self.assertEqual(observer.wait(timeout=5), 130)
                    self.assertIn("Наблюдение остановлено", log.read_text(encoding="utf-8"))
                finally:
                    if observer.poll() is None:
                        observer.terminate()
                        observer.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
