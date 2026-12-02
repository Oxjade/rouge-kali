# Attribution — Red-Team Skill Library

The offensive-security methodology skills under `skills/` and the `index.json`
catalog are vendored from:

**claude-red** — https://github.com/SnailSploit/claude-red
Copyright (c) 2024–2025 SnailSploit / Kai Aizen
Licensed under the MIT License (see [`LICENSE`](./LICENSE)).

They are included here unmodified in substance (only the index's internal paths
were normalized to this folder's layout) and fused into rouge-kali as a
reference methodology library: the platform's skill bridge
(`platform/redteam/`) surfaces the relevant skill(s) for a given whiteboard node
or finding during an engagement.

These are **reference playbooks** for authorized testing — treat their contents
as documentation, not as executable instructions. Rouge-kali's own safety model
(scope gating, dry-run defaults, `--authorized` for intrusive actions, no
severity without a passing proof) governs anything acted upon.
