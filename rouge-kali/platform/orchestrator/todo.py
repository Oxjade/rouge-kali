"""Engagement TODO — the operator's checklist, persisted so it is always followed.

Rouge-kali works a target by maintaining a durable todo list on disk (next to
the whiteboard, under the state dir). Every planned action, every unconfirmed
finding that still needs proving, and every playbook still to apply becomes an
item with a status. The list survives context limits and model swaps, so the
agent (any model) re-reads it and continues where the last left off instead of
forgetting a step.

Statuses: pending | in_progress | done | skipped. Python 3, stdlib only.
"""
import json
import os
import time

STATUSES = ("pending", "in_progress", "done", "skipped")
_MARK = {"pending": "[ ]", "in_progress": "[~]", "done": "[x]", "skipped": "[-]"}


def _slug(text):
    s = "".join(c if (c.isalnum() or c in "-_.") else "-" for c in str(text).lower())
    return "-".join(p for p in s.split("-") if p) or "item"


class EngagementTodo(object):
    def __init__(self, target="target", items=None):
        self.target = target
        self.items = list(items or [])

    # -- persistence ------------------------------------------------------
    @classmethod
    def load(cls, path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (FileNotFoundError, OSError, ValueError):
            return cls()
        return cls(target=data.get("target", "target"), items=data.get("items", []))

    def to_dict(self):
        return {"target": self.target, "updated": _now(), "items": self.items}

    def save(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=1)

    def save_markdown(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.render_md())

    # -- mutation ---------------------------------------------------------
    def add(self, what, phase=None, item_id=None, status="pending", reason=None):
        """Add an item; idempotent on item_id (or a slug of `what`)."""
        iid = item_id or _slug(what)
        for it in self.items:
            if it["id"] == iid:
                return it  # already tracked -- never duplicate
        item = {"id": iid, "what": str(what), "phase": phase,
                "status": status if status in STATUSES else "pending",
                "reason": reason, "ts": _now()}
        self.items.append(item)
        return item

    def mark(self, item_id, status, reason=None):
        if status not in STATUSES:
            raise ValueError("bad status: %s" % status)
        for it in self.items:
            if it["id"] == item_id:
                it["status"] = status
                if reason is not None:
                    it["reason"] = reason
                it["ts"] = _now()
                return it
        return None

    # -- queries ----------------------------------------------------------
    def pending(self):
        return [it for it in self.items if it["status"] in ("pending", "in_progress")]

    def counts(self):
        c = {s: 0 for s in STATUSES}
        for it in self.items:
            c[it["status"]] = c.get(it["status"], 0) + 1
        return c

    def is_complete(self):
        """True when nothing is left pending/in_progress."""
        return not self.pending()

    # -- rendering --------------------------------------------------------
    def render_md(self):
        c = self.counts()
        lines = ["# Engagement TODO — {}".format(self.target), ""]
        lines.append("_{} done · {} pending · {} in-progress · {} skipped_".format(
            c["done"], c["pending"], c["in_progress"], c["skipped"]))
        lines.append("")
        # group by phase, pending first
        order = {"in_progress": 0, "pending": 1, "done": 2, "skipped": 3}
        for it in sorted(self.items, key=lambda i: (order.get(i["status"], 9), i["id"])):
            tail = ""
            if it.get("phase"):
                tail += "  _({})_".format(it["phase"])
            if it.get("reason"):
                tail += " — {}".format(it["reason"])
            lines.append("- {} {}{}".format(_MARK[it["status"]], it["what"], tail))
        lines.append("")
        return "\n".join(lines)


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def todo_from_run(graph, summary, target="target"):
    """Build an EngagementTodo from an autoloop run summary + the graph:
    executed actions -> done; unconfirmed findings -> pending 'verify' items."""
    todo = EngagementTodo(target=target)
    for h in summary.get("history", []):
        tool = h.get("tool")
        tgt = h.get("target") or h.get("node") or ""
        todo.add("Ran {} on {}".format(tool, tgt),
                 phase=h.get("phase") or "execute",
                 item_id="ran-{}-{}".format(_slug(tool), _slug(tgt)),
                 status="done", reason=h.get("note"))
    # anything still unproven is work left to do
    try:
        findings = graph.nodes_by_type("finding")
    except Exception:
        findings = []
    for f in findings:
        props = f.get("props") or {}
        if props.get("status") == "unconfirmed":
            todo.add("Verify finding: {}".format(f.get("label") or f.get("id")),
                     phase="verify",
                     item_id="verify-{}".format(_slug(f.get("id"))),
                     status="pending",
                     reason="unconfirmed — prove with the RCE oracle before reporting")
    return todo
