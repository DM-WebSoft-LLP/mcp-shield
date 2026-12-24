# MCP Shield

[![CI](https://github.com/DM-WebSoft-LLP/mcp-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/DM-WebSoft-LLP/mcp-shield/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9--3.12-3776AB?style=flat&logo=python&logoColor=white)
![Zero deps](https://img.shields.io/badge/runtime%20deps-0-success?style=flat)
![License: MIT](https://img.shields.io/badge/license-MIT-green?style=flat)
![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen?style=flat)

> An AI Pod by **DMAI**, the AI studio at DM WebSoft LLP.

**A governance gateway for MCP servers.** The Model Context Protocol connects your agent to tools, but [the spec deliberately does not enforce security](https://modelcontextprotocol.io/), and most servers ship with no logging, no allow-list, and no approval step. Security researchers summed up the state of the ecosystem as ["15,465 MCP servers, 0 governance."](https://infosecurity-magazine.com/news/mcp-creating-major-governance-gaps) MCP Shield is the missing layer: it sits between the client and the server and governs every call.

- 🧾 **Audit everything** - an ordered, exportable log of every tool call and decision. The protocol mandates none; MCP Shield keeps one.
- 🚦 **Allow-list + deny rules** - run only the tools you approved, block dangerous arguments (path traversal, `rm -rf`, SQL drops), and rate-limit per tool.
- ✋ **Approval gates** - high-risk tools (send_email, delete_file, run_command, pay, transfer) do not run without an explicit yes. Default is deny.
- 🛡️ **Result scanning** - tool outputs are attacker-controlled text; MCP Shield scans them for prompt injection and can quarantine the poisoned ones.
- ⚡ **Zero-key, zero-dependency** - pure Python standard library. `pip install` and the demo runs offline against a bundled mock server.

## Quickstart

```bash
pip install mcp-shield
```

See it govern a full session with no setup:

```bash
mcp-shield demo
```
```
✅ allowed  get_weather(city=Dubai)
✅ allowed  read_file(path=notes.txt)
⛔ blocked  read_file(path=../../etc/passwd)        # deny-pattern on arguments
⛔ blocked  send_email(to=x@y.com, body=hi)         # high-risk, approval denied
⚠️  flagged  fetch_page(url=https://velora.example)  # poisoned result caught
```

## Put it in front of a real MCP server

MCP Shield is a transparent stdio proxy. Wherever your client launches an MCP server, launch it through the shield instead:

```jsonc
// before
{ "command": "npx", "args": ["-y", "some-mcp-server"] }

// after
{ "command": "mcp-shield",
  "args": ["run", "--block-flagged", "--audit-file", "mcp-audit.jsonl",
           "--", "npx", "-y", "some-mcp-server"] }
```

Flags: `--block-flagged` quarantines tool results that look like injection; `--allow-high-risk` auto-approves gated tools (unsafe, off by default); `--audit-file` appends a JSONL trail.

## In code

```python
from mcp_shield import Gateway, Policy, InProcessServer, allow_approver

gw = Gateway(Policy(allow=["get_weather", "read_file"]), approver=allow_approver)
response = gw.call(request, server)   # request/response are JSON-RPC dicts
print(gw.audit.table())
```

## How it works

```
MCP client ──JSON-RPC──▶  MCP Shield  ──JSON-RPC──▶  MCP server
                             │  policy.decide(tool, args) -> allow / deny / approve
                             │  audit.record(...)
                             ◀── result ── scan for injection ── quarantine?
```

Each `tools/call` is checked against the policy before it reaches the server; each result is scanned before it reaches the client. Everything is logged in order. Nothing else about the session is changed.

## Policy

```python
Policy(
    allow=None,                       # if set, ONLY these tool names may run
    deny=[],                          # never-run tools
    high_risk=["send_email", ...],    # require approval
    deny_arg_patterns=[r"rm\s+-rf"],  # regex over serialized arguments
    rate_limit={"search": 20},        # max calls per session
    scan_results=True,
)
```
Load one from JSON with `Policy.from_file("policy.json")`.


## Honest limits

This is a **policy and signature** layer, not a sandbox. v0.1 governs client-initiated `tools/call` over the stdio transport; it does not sandbox the server process, inspect every server-initiated message type, or stop an adaptive attacker who already controls the server. Use it as part of defense-in-depth: least-privilege tools, human approval for high-risk actions, and egress controls still matter.

## The suite

Part of DM WebSoft's **production-safety pods for AI**:

| Pod | What it does |
|---|---|
| 📌 [GroundRAG](https://github.com/DM-WebSoft-LLP/groundrag) | Grounded, cited RAG that refuses when the answer is not in your documents |
| 🛡️ [Quarantyne](https://github.com/DM-WebSoft-LLP/quarantyne) | A prompt-injection firewall for untrusted content |
| 🧾 [MCP Shield](https://github.com/DM-WebSoft-LLP/mcp-shield) | A governance gateway for MCP servers |
| ⚡ [lmbrake](https://github.com/DM-WebSoft-LLP/lmbrake) | A semantic cache that cuts LLM cost and latency |
| 🔒 [piiguard](https://github.com/DM-WebSoft-LLP/piiguard) | Detect and redact PII before it reaches an LLM |
| ❓ [abstain](https://github.com/DM-WebSoft-LLP/abstain) | Detect hallucinations by self-consistency and abstain when unsure |

## Using MCP Shield in your project? Add the badge

Paste this into your README so others can find it:

```markdown
[![Guarded by MCP Shield](https://img.shields.io/badge/guarded%20by-MCP%20Shield-6c7bff)](https://github.com/DM-WebSoft-LLP/mcp-shield)
```

[![Guarded by MCP Shield](https://img.shields.io/badge/guarded%20by-MCP%20Shield-6c7bff)](https://github.com/DM-WebSoft-LLP/mcp-shield)

## Built by DM WebSoft

**DM WebSoft** builds AI-native applications that are safe for production: governed, audited, and evaluated. 10+ years, 500+ projects.

📧 **bhargav@dmwebsoft.com** · 💬 **WhatsApp [+91 97128 00450](https://wa.me/919712800450)** · 🌐 [dmwebsoft.com](https://www.dmwebsoft.com)

## License

MIT © DM WebSoft LLP.
