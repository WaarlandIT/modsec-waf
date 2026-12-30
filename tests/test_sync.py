"""Unit tests for the ruleset sync (FR-2..5, FR-10, FR-12, FR-13, NFR-1, NFR-3, NFR-5).

The sync is exercised as a script against a fixture HTTP server (P7): no live
GitHub, no docker, no running nginx.
"""

from __future__ import annotations

import json
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))

from fixture_server import RulesetServer, tarball_bytes  # noqa: E402
from helpers import (  # noqa: E402
    REPO,
    RULE_CONF,
    SyncRun,
    make_rules_tree,
    tmp_dir,
)

STATUS_KEYS = {"ruleset_hash", "loaded_commit", "last_sync", "last_result", "last_error"}
RESULTS = {"loaded", "unchanged", "rejected", "fetch_failed"}


class TestSyncFetch(unittest.TestCase):
    """FR-2: rule set is fetched from an HTTP(S) URL, no credentials."""

    def test_fetches_and_installs_ruleset(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                cp = run.run()
                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertEqual(run.installed_rules(), ["CVE-2026-0001.conf"])
                self.assertEqual(run.status()["last_result"], "loaded")
                self.assertIn("waf-sync:", cp.stderr)
            finally:
                srv.stop()

    def test_no_credentials_in_url_or_code(self):
        code = (REPO / "waf" / "bin" / "sync_ruleset.sh").read_text()
        for needle in ("Authorization", "GITHUB_TOKEN", "@github.com", "Bearer"):
            self.assertNotIn(needle, code)


class TestSyncValidateAndReload(unittest.TestCase):
    """FR-3: a changed hash is validated and only then reloaded."""

    def test_changed_ruleset_reloads_once(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                self.assertEqual(run.run().returncode, 0)
                self.assertEqual(run.reloads(), 1)
                self.assertEqual(run.status()["last_result"], "loaded")
            finally:
                srv.stop()

    def test_validation_failure_keeps_old_ruleset_and_does_not_reload(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                self.assertEqual(run.run().returncode, 0)
                before = run.status()["ruleset_hash"]

                # New revision, but nginx -t now fails: must be rejected.
                make_rules_tree(tmp / "src", rules={"CVE-2026-0002": RULE_CONF})
                srv.payload = tarball_bytes(tmp / "src")
                run.nginx_test = "false"
                cp = run.run()

                self.assertEqual(cp.returncode, 2, cp.stderr)
                self.assertEqual(run.reloads(), 1, "no reload on rejected ruleset")
                st = run.status()
                self.assertEqual(st["last_result"], "rejected")
                self.assertEqual(st["ruleset_hash"], before)
                self.assertIsNotNone(st["last_error"])
                self.assertEqual(run.installed_rules(), ["CVE-2026-0001.conf"])
            finally:
                srv.stop()


class TestSyncUnchanged(unittest.TestCase):
    """FR-4: same hash -> nothing reloaded, reported unchanged."""

    def test_same_ruleset_no_reload(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                self.assertEqual(run.run().returncode, 0)
                self.assertEqual(run.reloads(), 1)
                cp = run.run()
                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertEqual(run.reloads(), 1)
                self.assertEqual(run.status()["last_result"], "unchanged")
            finally:
                srv.stop()


class TestSyncFailures(unittest.TestCase):
    """FR-5: rejection or network failure keeps the loaded ruleset."""

    def test_http_error_keeps_ruleset_and_reports(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                run.run()
                srv.status = 500
                cp = run.run()
                self.assertEqual(cp.returncode, 1, cp.stderr)
                st = run.status()
                self.assertEqual(st["last_result"], "fetch_failed")
                self.assertIn("500", st["last_error"])
                self.assertEqual(run.installed_rules(), ["CVE-2026-0001.conf"])
                self.assertEqual(run.reloads(), 1)
                self.assertIn("waf-sync:", cp.stderr)
            finally:
                srv.stop()

    def test_connection_refused_reports_fetch_failed(self):
        with tmp_dir() as d:
            tmp = Path(d)
            run = SyncRun(tmp, "http://127.0.0.1:1/rules.tar.gz")
            cp = run.run()
            self.assertEqual(cp.returncode, 1)
            self.assertEqual(run.status()["last_result"], "fetch_failed")

    def test_retry_after_failure_loads_again(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            srv = RulesetServer(tree, status=503).start()
            try:
                run = SyncRun(tmp, srv.url)
                self.assertEqual(run.run().returncode, 1)
                srv.status = 200
                self.assertEqual(run.run().returncode, 0)
                self.assertEqual(run.status()["last_result"], "loaded")
                self.assertIsNone(run.status()["last_error"])
            finally:
                srv.stop()


class TestStatusJson(unittest.TestCase):
    """FR-10, NFR-5: fixed status shape after every outcome, no growth."""

    def test_status_fields_after_success(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                run.run()
                raw = run.status_file.read_text()
                st = json.loads(raw)
                self.assertEqual(set(st), STATUS_KEYS)
                self.assertIn(st["last_result"], RESULTS)
                self.assertTrue(st["ruleset_hash"].startswith("sha256:"))
                self.assertTrue(st["loaded_commit"])
                self.assertTrue(st["last_sync"].endswith("Z"))
                self.assertIsNone(st["last_error"])
                run.run()
                self.assertEqual(run.status_file.read_text().count("\n"), raw.count("\n"))
            finally:
                srv.stop()

    def test_status_fields_after_rejected(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                run.nginx_test = "false"
                run.run()
                st = run.status()
                self.assertEqual(set(st), STATUS_KEYS)
                self.assertEqual(st["last_result"], "rejected")
                self.assertTrue(st["last_error"])
            finally:
                srv.stop()


class TestRulesetContract(unittest.TestCase):
    """FR-12: per-CVE .conf plus a testcase, nothing else."""

    def test_missing_testcase_rejected(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src", tests={"unrelated": "x"})
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                cp = run.run()
                self.assertEqual(cp.returncode, 2, cp.stderr)
                self.assertEqual(run.status()["last_result"], "rejected")
                self.assertIn("testcase", run.status()["last_error"])
            finally:
                srv.stop()

    def test_non_cve_rule_file_rejected(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            (tree / "rules" / "custom.conf").write_text(RULE_CONF)
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                cp = run.run()
                self.assertEqual(cp.returncode, 2, cp.stderr)
                self.assertEqual(run.status()["last_result"], "rejected")
                self.assertIn("CVE-", run.status()["last_error"])
            finally:
                srv.stop()

    def test_empty_ruleset_is_rejected(self):
        """A ruleset with no rule files at all is not a valid ruleset."""
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src", rules={}, tests={})
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                cp = run.run()
                self.assertEqual(cp.returncode, 2, cp.stderr)
                self.assertEqual(run.status()["last_result"], "rejected")
            finally:
                srv.stop()


class TestCrsInHash(unittest.TestCase):
    """FR-13: CRS version is part of the hash; a CRS change triggers reload."""

    def test_crs_version_change_changes_hash_and_reloads(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                run.run()
                h1 = run.status()["ruleset_hash"]
                reloads = run.reloads()

                (run.crs_dir / "rules" / "REQUEST-901-INITIALIZATION.conf").write_text(
                    "# OWASP CRS ver.4.26.0 - fixture\n"
                )
                cp = run.run()
                self.assertEqual(cp.returncode, 0, cp.stderr)
                h2 = run.status()["ruleset_hash"]
                self.assertNotEqual(h1, h2)
                self.assertEqual(run.reloads(), reloads + 1)
                self.assertEqual(run.status()["last_result"], "loaded")
            finally:
                srv.stop()


class TestPerformanceAndInterval(unittest.TestCase):
    """NFR-1: sync under 10 s; NFR-3: hourly default interval."""

    def test_sync_under_ten_seconds(self):
        with tmp_dir() as d:
            tmp = Path(d)
            tree = make_rules_tree(tmp / "src")
            srv = RulesetServer(tree).start()
            try:
                run = SyncRun(tmp, srv.url)
                t0 = time.monotonic()
                cp = run.run()
                elapsed = time.monotonic() - t0
                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertLess(elapsed, 10.0)
            finally:
                srv.stop()

    def test_default_interval_is_3600(self):
        text = (REPO / "waf" / "bin" / "sync_supervisor.sh").read_text()
        self.assertIn("WAF_INTERVAL_SECONDS:-3600", text)
        compose = (REPO / "docker-compose.yaml").read_text()
        self.assertIn("WAF_INTERVAL_SECONDS:-3600", compose)


if __name__ == "__main__":
    unittest.main()
