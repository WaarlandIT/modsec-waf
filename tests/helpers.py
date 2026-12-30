"""Shared helpers for the sync tests: a ruleset fixture tree and a runner."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SYNC = REPO / "waf" / "bin" / "sync_ruleset.sh"

RULE_CONF = """\
SecRule REQUEST_URI "@contains /cve-test" \\
    "id:1000001,phase:1,deny,status:403,log,msg:'CVE test rule'"
"""

TESTCASE = """\
meta:
  author: fixture
tests:
  - test_title: rule fires on the marker
    stages:
      - stage:
          input:
            method: GET
            uri: /cve-test
          output:
            status: 403
"""


def make_rules_tree(root: Path, *, rules: dict[str, str] | None = None,
                    tests: dict[str, str] | None = None,
                    extra: dict[str, str] | None = None) -> Path:
    """Create a ruleset tree: rules/CVE-x.conf + tests/CVE-x.yaml per rule."""
    root.mkdir(parents=True, exist_ok=True)
    if rules is None:
        rules = {"CVE-2026-0001": RULE_CONF}
    if tests is None:
        tests = {name: TESTCASE for name in rules}
    (root / "rules").mkdir(exist_ok=True)
    (root / "tests").mkdir(exist_ok=True)
    for name, body in rules.items():
        (root / "rules" / f"{name}.conf").write_text(body)
    for name, body in tests.items():
        (root / "tests" / f"{name}.yaml").write_text(body)
    for rel, body in (extra or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return root


class SyncRun:
    """Runs sync_ruleset.sh against a fixture server with a temp state dir.

    Validation is stubbed: the real validator (nginx -t) is exercised by the
    e2e suite on hermes-test; here WAF_NGINX_TEST is `true`, except when a
    test wants to force a validation failure.
    """

    def __init__(self, tmp: Path, url: str, *, nginx_test: str = "true",
                 crs_dir: Path | None = None, env: dict[str, str] | None = None):
        self.tmp = tmp
        self.url = url
        self.state = tmp / "state"
        self.rules = self.state / "rules"
        self.status_file = self.state / "status.json"
        self.reload_marker = tmp / "reloaded"
        self.reload_cmd = f"echo reloaded >> {self.reload_marker}"
        self.crs_dir = crs_dir if crs_dir is not None else tmp / "crs"
        (self.crs_dir / "rules").mkdir(parents=True, exist_ok=True)
        (self.crs_dir / "rules" / "REQUEST-901-INITIALIZATION.conf").write_text(
            "# OWASP CRS ver.4.25.2 - fixture\n"
        )
        self.nginx_test = nginx_test
        self.env = env or {}

    def run(self) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        # No real nginx master: the reload path must be exercised, so point the
        # pid check at a pid that is always alive (this test process).
        fake_pid = self.tmp / "fake-nginx.pid"
        fake_pid.write_text(f"{os.getpid()}\n")
        env.update({
            "WAF_RULES_URL": self.url,
            "WAF_PID_FILE": str(fake_pid),
            "WAF_RULES_DIR": str(self.rules),
            "WAF_STATUS_FILE": str(self.status_file),
            "WAF_RELOAD_CMD": self.reload_cmd,
            "WAF_NGINX_TEST": self.nginx_test,
            "WAF_CRS_DIR": str(self.crs_dir),
            "WAF_FETCH_TIMEOUT": "5",
        })
        env.update(self.env)
        return subprocess.run(
            ["sh", str(SYNC)], env=env, capture_output=True, text=True, timeout=30
        )

    def status(self) -> dict:
        return json.loads(self.status_file.read_text())

    def reloads(self) -> int:
        if not self.reload_marker.exists():
            return 0
        return len(self.reload_marker.read_text().splitlines())

    def installed_rules(self) -> list[str]:
        d = self.rules / "rules"
        if not d.is_dir():
            return []
        return sorted(p.name for p in d.glob("*.conf"))


def tmp_dir() -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(prefix="waf-test-")
