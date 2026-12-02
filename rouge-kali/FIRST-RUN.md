# First Real Run — Checklist

Everything in rouge-kali is tested in isolation, but it has not yet been driven
against a live target with a full Kali toolset. The first real engagement is a
*tuning* run. This is the guide.

> **Authorized testing only.** Run only against a target you own or have written
> permission to test. Scope every node; `scope: "out"` is never touched.

## 0. Before you start
```bash
cd ~/rouge-kali && git pull origin main
cd rouge-kali/platform/toolsmith && cargo build --release
./target/release/toolsmith scan --out ../generated-tools --registry ../tools/registry.generated.json
cd .. && python3 tools/enumerate_tools.py        # confirm which tools are present
```
- Make sure the tools you expect are installed (`enumerate_tools` / the toolsmith
  `INDEX.md`). Missing tools are skipped cleanly, not errors.
- `cveintel` needs outbound internet (NVD/CISA/EPSS/OSV). Set `NVD_API_KEY` for a
  higher rate limit.

## 1. Start small and in dry-run
```bash
python3 -m orchestrator.autoloop --graph ~/rouge-kali-state/<target>/graph.json
```
- Read the **plan** before running anything. Check the commands look right for
  your tool versions.
- Watch the whiteboard fill: `python3 dashboard/server.py` → http://127.0.0.1:8787

## 2. Then run it for real, passive first
```bash
python3 -m orchestrator.autoloop --run --graph ~/rouge-kali-state/<target>/graph.json
# add --authorized only when you want intrusive tools to fire:
python3 -m orchestrator.autoloop --run --authorized --src /path/to/source
```

## 3. What to watch (and the likely first-run tweaks)
| Symptom | Likely cause | Fix |
|---|---|---|
| A tool "skipped: tool missing" you *do* have | binary name ≠ registry `binary` | fix that tool's `binary` in `tools/registry.json` |
| A tool runs but nothing lands on the graph | no parser, or flag/format mismatch | check the invocation template; add/adjust a parser in `tools/parsers/` |
| Command looks wrong for your version | template drift | edit the tool's `invocation` in the registry |
| Loop too aggressive | `--broad` on by default | add `--no-broad`, or lower `--broad-limit` |
| cveintel returns 0 | no network / host blocked | allow NVD/CISA/EPSS/OSV egress; retry |

## 4. Always work the TODO
After each run, rouge-kali writes `~/rouge-kali-state/<target>/todo.md`. **Follow
it**: pending items are work left (unverified findings, surfaces not yet covered).
- Prove unconfirmed findings before trusting severity:
  `python3 -m rce.verify --finding <id> --target <t> --authorized`
- Re-run the loop to continue; the todo + whiteboard carry state forward.
- An engagement isn't done while items are still `pending`.

## 5. Close the loop — feed misses back
This is what makes it stronger over time. For every real bug it **missed**:
- known-shape (a sink, a CVE, a tool's output) → add a parser / a codegraph sink /
  a registry entry so it's caught **deterministically next time**;
- a methodology gap → note the right `references/redteam/` playbook (or add one).

The deterministic floor should rise after every engagement. Features are
secondary; the flywheel is the point.
