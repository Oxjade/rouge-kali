"""Per-phase, per-node tool batteries — the in-house coverage checklist.

The research is clear: there is no public "mandatory per-service battery", so we
define one. These tables are the deterministic backbone of pipeline.py — they say,
for each phase and each kind of node, exactly which tools must be attempted, in a
fixed order. The controller (not a model) walks them identically every run.

A battery entry lists tool NAMES; the controller runs only those present in the
registry (others are skipped and recorded as such), so the tables can be generous.
"""
import sys
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from orchestrator.orchestrate import _is_http_service  # noqa: E402

# The fixed phase sequence. The controller runs these in this order, always.
PHASES = ["enumerate", "probe", "test", "cve", "poc", "confirm"]

_DB_WORDS = ("postgres", "mysql", "maria", "mssql", "mongo", "redis", "oracle",
             "cassandra", "elastic", "5432", "3306", "1433", "6379", "27017", "9200")
_SMB_WORDS = ("smb", "445", "netbios", "rpc", "microsoft-ds")
_REMOTE_WORDS = ("ssh", "22", "rdp", "3389", "winrm", "5985", "telnet", "ftp", "21")


def service_class(node):
    """Classify a service node into a battery bucket (deterministic)."""
    if node.get("type") != "service":
        return None
    if _is_http_service(node):
        return "http"
    blob = ((node.get("label") or "") + " " +
            " ".join(str(v) for v in (node.get("props") or {}).values())).lower()
    if any(w in blob for w in _DB_WORDS):
        return "db"
    if any(w in blob for w in _SMB_WORDS):
        return "smb"
    if any(w in blob for w in _REMOTE_WORDS):
        return "remote"
    return "other"


# ---------------------------------------------------------------------------
# The batteries. Each rule: (phase, applies(node)->bool, [tools...], intrusive).
# Tools run in list order; the controller dedupes (phase, tool, node).
# ---------------------------------------------------------------------------
def _ty(t):
    return lambda n: n.get("type") == t


def _svc(cls):
    return lambda n: service_class(n) == cls


BATTERIES = [
    # ---- ENUMERATE: discover the surface (passive/safe) ----
    ("enumerate", _ty("domain"),    ["subfinder", "amass", "dnsx", "httpx", "katana"], False),
    ("enumerate", _ty("subdomain"), ["httpx", "katana"], False),
    ("enumerate", _ty("host"),      ["nmap", "masscan"], False),

    # ---- PROBE: fingerprint / characterise each surface (passive/safe) ----
    ("probe", _svc("http"),  ["whatweb", "wafw00f", "httpx", "nuclei"], False),
    ("probe", _svc("db"),    ["nmap"], False),
    ("probe", _svc("smb"),   ["nmap"], False),
    ("probe", _svc("remote"),["nmap"], False),
    ("probe", _ty("endpoint"), ["httpx", "ffuf", "gobuster", "katana"], False),

    # ---- TEST: the vuln battery (intrusive -> needs --authorized) ----
    ("test", _svc("http"),   ["nuclei", "nikto", "dalfox", "sqlmap"], True),
    ("test", _svc("db"),     ["nuclei"], True),
    ("test", _svc("smb"),    ["nuclei"], True),
    ("test", _svc("remote"), ["nuclei"], True),
    ("test", _ty("endpoint"),["nuclei", "ffuf", "dalfox", "sqlmap", "commix"], True),
    ("test", _ty("credential"), ["hydra"], True),
]

# Phases handled specially by the controller (not node×tool batteries):
#   cve     -> cveintel.enrich_graph over all in-scope services
#   poc     -> mark each unconfirmed finding poc-pending (+ codegraph if --src)
#   confirm -> rce.confirm each unconfirmed finding (gated)
SPECIAL_PHASES = {"cve", "poc", "confirm"}

# Node types that TEST also augments with EVERY installed, category-appropriate,
# targetable registry tool (so the whole Kali toolset is used, not just the list).
AUGMENT_TEST_TYPES = ("service", "endpoint", "host")
