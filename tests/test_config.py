"""Config contract tests (FR-8, FR-11, NFR-4, NFR-6): blocking, CRS PL1, no creds.

These read the files in the repo; the e2e suite proves they behave that way in
a running container.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOCKERFILE = REPO / "Dockerfile"
COMPOSE = REPO / "docker-compose.yaml"
SETUP = REPO / "waf" / "templates" / "modsecurity.d" / "setup.conf.template"
SITE = REPO / "waf" / "templates" / "conf.d" / "default.conf.template"
ENTRYPOINT = REPO / "waf" / "bin" / "entrypoint.sh"
SUPERVISOR = REPO / "waf" / "bin" / "sync_supervisor.sh"


def env_defaults(text: str) -> dict[str, str]:
    """Parse KEY=value pairs from Dockerfile ENV / compose environment blocks."""
    out: dict[str, str] = {}
    for m in re.finditer(r"([A-Z][A-Z0-9_]+)=([^\s\"']+)", text):
        out.setdefault(m.group(1), m.group(2))
    for m in re.finditer(r"([A-Z][A-Z0-9_]+):\s*\"\$\{([A-Z0-9_]+):-([^}]*)\}\"", text):
        out.setdefault(m.group(1), m.group(3))
    return out


class TestBlockingEngine(unittest.TestCase):
    """FR-8 / NFR-6: SecRuleEngine On by default, never detection-only."""

    def test_dockerfile_sets_blocking_engine(self):
        env = env_defaults(DOCKERFILE.read_text())
        self.assertEqual(env.get("MODSEC_RULE_ENGINE", "").lower(), "on")
        for forbidden in ("DetectionOnly", "Off"):
            self.assertNotIn(f"MODSEC_RULE_ENGINE={forbidden}", DOCKERFILE.read_text())

    def test_compose_defaults_blocking(self):
        env = env_defaults(COMPOSE.read_text())
        self.assertEqual(env.get("MODSEC_RULE_ENGINE", "").lower(), "on")


class TestCrsParanoia(unittest.TestCase):
    """FR-8: OWASP CRS paranoia level 1."""

    def test_dockerfile_pl1(self):
        env = env_defaults(DOCKERFILE.read_text())
        self.assertEqual(env.get("BLOCKING_PARANOIA"), "1")
        self.assertEqual(env.get("DETECTION_PARANOIA"), "1")

    def test_compose_pl1(self):
        env = env_defaults(COMPOSE.read_text())
        self.assertEqual(env.get("BLOCKING_PARANOIA"), "1")
        self.assertEqual(env.get("DETECTION_PARANOIA"), "1")


class TestAgentRulesInclude(unittest.TestCase):
    """FR-8: agent rules load through their own include."""

    def test_setup_includes_synced_agent_rules(self):
        text = SETUP.read_text()
        includes = re.findall(r"^Include\s+(\S+)", text, re.MULTILINE)
        self.assertIn("/var/lib/waf/rules/rules/*.conf", includes)
        self.assertTrue(any("owasp-crs" in i and i.endswith(".conf") for i in includes))
        self.assertTrue(any(i.endswith("crs-setup.conf") for i in includes))

    def test_agent_rules_included_after_crs(self):
        text = SETUP.read_text()
        crs = text.index("owasp-crs/rules/*.conf")
        agent = text.index("/var/lib/waf/rules/rules/*.conf")
        self.assertGreater(agent, crs)


class TestSiteConfig(unittest.TestCase):
    """FR-6/FR-7: reverse proxy + health endpoint, no request blocking blanket."""

    def test_template_proxies_to_backend(self):
        text = SITE.read_text()
        self.assertIn("proxy_pass ${BACKEND};", text)
        self.assertIn("location = /healthz", text)
        self.assertNotIn("modsecurity off", text)


class TestNoSecrets(unittest.TestCase):
    """NFR-4: no credentials in the tree; sync fetches a public URL."""

    def test_no_secret_like_values(self):
        patterns = [
            r"ghp_[A-Za-z0-9]{20,}",
            r"github_pat_[A-Za-z0-9_]{20,}",
            r"Authorization:\s*(Bearer|token)",
        ]
        files = [p for p in REPO.rglob("*") if p.is_file()
                 and ".git" not in p.parts and ".specs" not in p.parts
                 and p.name not in ("test_config.py",) and p.suffix in
                 (".sh", ".py", ".yaml", ".yml", ".template", ".md", "") and
                 p.stat().st_size < 100_000]
        for path in files:
            text = path.read_text(errors="ignore")
            for pat in patterns:
                self.assertIsNone(re.search(pat, text), f"{pat} in {path}")

    def test_default_rules_url_is_public_https(self):
        for path in (DOCKERFILE, COMPOSE, REPO / "waf" / "bin" / "sync_ruleset.sh"):
            text = path.read_text()
            m = re.search(r"https://codeload\.github\.com/\S+", text)
            self.assertIsNotNone(m, f"no public default URL in {path}")
            self.assertNotIn("@", m.group(0))


class TestNoAgentInImage(unittest.TestCase):
    """FR-11: the WAF only consumes; no agent/LLM client in the container."""

    def test_no_agent_dependency(self):
        text = DOCKERFILE.read_text()
        for forbidden in ("anthropic", "openai", "claude", "llm"):
            self.assertNotIn(forbidden, text.lower())
        compose = COMPOSE.read_text()
        self.assertNotIn("claude", compose.lower())

    def test_supervisor_defaults(self):
        text = SUPERVISOR.read_text()
        self.assertIn("WAF_INTERVAL_SECONDS:-3600", text)
        self.assertIn("--once", text)
        self.assertIn("--loop", text)

    def test_entrypoint_is_fail_closed(self):
        text = ENTRYPOINT.read_text()
        self.assertIn("ready", text)
        self.assertIn("exec nginx", text)


if __name__ == "__main__":
    unittest.main()
