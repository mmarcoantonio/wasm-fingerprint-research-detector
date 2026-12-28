import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR))
sys.path.insert(0, str(PROJECT_DIR / "src"))

import process_cleanup  # noqa: E402
from scripts import worker  # noqa: E402


class OutcomeTests(unittest.TestCase):
    def test_success_is_done(self):
        self.assertEqual(worker.outcome_for(0, 5, 1, 3, 0), ("done", True, False))

    def test_fast_failure_returns_without_consuming_attempt(self):
        self.assertEqual(worker.outcome_for(1, 20, 11, 13, 0), ("pending", False, True))

    def test_fast_failure_on_last_attempt_still_does_not_fail_shard(self):
        self.assertEqual(worker.outcome_for(1, 20, 13, 13, 2), ("pending", False, True))

    def test_repeated_fast_failures_start_consuming_attempts(self):
        limit = worker.MAX_INFRA_FAILURES_PER_SHARD
        self.assertEqual(worker.outcome_for(1, 20, 11, 13, limit), ("pending", True, True))
        self.assertEqual(worker.outcome_for(1, 20, 13, 13, limit), ("failed", True, True))

    def test_slow_failure_consumes_attempt(self):
        self.assertEqual(worker.outcome_for(1, 3600, 11, 13, 0), ("pending", True, False))
        self.assertEqual(worker.outcome_for(1, 3600, 13, 13, 0), ("failed", True, False))

    def test_stop_never_consumes_attempt(self):
        self.assertEqual(worker.outcome_for(1, 5, 13, 13, 0, True), ("pending", False, False))


@unittest.skipUnless(sys.platform.startswith("linux"), "usa /proc")
class ProcessCleanupTests(unittest.TestCase):
    def test_kill_tree_kills_grandchildren(self):
        parent = subprocess.Popen(
            [sys.executable, "-c",
             "import subprocess,sys,time;"
             "subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']);"
             "time.sleep(60)"],
        )
        try:
            deadline = time.monotonic() + 10
            while not process_cleanup.descendants(parent.pid) and time.monotonic() < deadline:
                time.sleep(0.05)
            children = process_cleanup.descendants(parent.pid)
            self.assertEqual(len(children), 1)
            process_cleanup.kill_tree(parent.pid)
            parent.wait(timeout=10)
            deadline = time.monotonic() + 10
            while Path(f"/proc/{children[0]}").exists() and time.monotonic() < deadline:
                stat = Path(f"/proc/{children[0]}/stat").read_text()
                if stat[stat.rfind(")") + 2] == "Z":
                    break
                time.sleep(0.05)
            alive = Path(f"/proc/{children[0]}/stat")
            if alive.exists():
                stat = alive.read_text()
                self.assertEqual(stat[stat.rfind(")") + 2], "Z")
        finally:
            if parent.poll() is None:
                parent.kill()

    def test_remove_chromium_tmp_only_removes_chromium_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "org.chromium.Chromium.abc123").mkdir()
            (base / "org.chromium.Chromium.abc123" / "Default").mkdir()
            (base / ".org.chromium.Chromium.xyz789").mkdir()
            (base / ".X99-lock").write_text("1")
            (base / ".X11-unix").mkdir()
            self.assertEqual(process_cleanup.remove_chromium_tmp(base), 2)
            self.assertEqual(sorted(p.name for p in base.iterdir()), [".X11-unix", ".X99-lock"])

    def test_resource_snapshot_reports_processes(self):
        snapshot = process_cleanup.resource_snapshot()
        self.assertGreater(snapshot["processes"], 0)
        self.assertIn("chromium_tmp_dirs", snapshot)


class VisitErrorClassificationTests(unittest.TestCase):
    def setUp(self):
        try:
            from main import classify_visit_error
        except ImportError as erro:  # selenium ausente fora da imagem
            self.skipTest(f"dependências ausentes: {erro}")
        self.classify = classify_visit_error

    def test_dead_browser_is_browser_error(self):
        self.assertEqual(
            self.classify("Message: tab crashed\n  (Session info: chrome=151)"), "browser_error"
        )
        self.assertEqual(self.classify("Message: invalid session id"), "browser_error")
        self.assertEqual(self.classify("chrome not reachable"), "browser_error")

    def test_timeouts_and_site_errors_keep_previous_classes(self):
        self.assertEqual(
            self.classify("Message: timeout: Timed out receiving message from renderer: 60.000"),
            "timeout",
        )
        self.assertEqual(
            self.classify("Message: unknown error: net::ERR_TUNNEL_CONNECTION_FAILED"),
            "navigation_error",
        )
        self.assertEqual(self.classify(""), "navigation_error")


if __name__ == "__main__":
    unittest.main()
