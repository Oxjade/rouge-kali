#!/usr/bin/env python3
"""Offline tests for the registry-driven tool-suggestion layer.

No real tools are required: installations are forced via a monkeypatched
shutil.which so the ranking logic is deterministic. Run from platform/:

    python3 -m unittest orchestrator.test_suggest
"""

import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

PLATFORM_ROOT = Path(__file__).resolve().parent.parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from orchestrator.orchestrate import suggest_tools, _node_categories

REGISTRY = {
    "nmap":     {"name": "nmap", "category": "recon", "safe": True, "invocation": "nmap {target}"},
    "amass":    {"name": "amass", "category": "recon", "safe": True, "invocation": "amass {target}"},
    "nikto":    {"name": "nikto", "category": "web", "safe": False, "invocation": "nikto {target}"},
    "ffuf":     {"name": "ffuf", "category": "web", "safe": False, "invocation": "ffuf {target}"},
    "hydra":    {"name": "hydra", "category": "password", "safe": False, "invocation": "hydra {target}"},
    "scratch":  {"name": "scratch", "category": "web", "safe": True, "invocation": "scratch {target}",
                 "source": "toolsmith"},
}

HOST = {"id": "host:10.0.0.10", "type": "host", "props": {"ip": "10.0.0.10"}}
WEB = {"id": "service:10.0.0.10:443", "type": "service",
       "props": {"port": 443, "product": "nginx", "scheme": "https"}}
SSH = {"id": "service:10.0.0.10:22", "type": "service",
       "props": {"port": 22, "product": "OpenSSH"}}


def _installed(_binary):
    return "/usr/bin/x"


class TestSuggest(unittest.TestCase):
    def setUp(self):
        self._p = mock.patch.object(shutil, "which", side_effect=_installed)
        self._p.start()

    def tearDown(self):
        self._p.stop()

    def test_http_service_prefers_web_tools(self):
        names = [t["tool"] for t in suggest_tools(WEB, REGISTRY, limit=4)]
        self.assertIn("nikto", names)
        self.assertIn("ffuf", names)
        self.assertNotIn("hydra", names)

    def test_host_excludes_domain_only_tools(self):
        names = [t["tool"] for t in suggest_tools(HOST, REGISTRY, limit=6)]
        self.assertIn("nmap", names)
        self.assertNotIn("amass", names)

    def test_ssh_yields_password_tools(self):
        names = [t["tool"] for t in suggest_tools(SSH, REGISTRY, limit=6)]
        self.assertIn("hydra", names)

    def test_curated_ranks_before_toolsmith(self):
        cats = _node_categories(WEB)
        self.assertEqual(cats[0], "web")
        names = [t["tool"] for t in suggest_tools(WEB, REGISTRY, limit=6)]
        # curated web tools (nikto/ffuf) come before the toolsmith "scratch"
        self.assertLess(names.index("nikto"), names.index("scratch"))

    def test_uninstalled_filtered(self):
        with mock.patch.object(shutil, "which", return_value=None):
            self.assertEqual(suggest_tools(WEB, REGISTRY), [])


if __name__ == "__main__":
    unittest.main()
