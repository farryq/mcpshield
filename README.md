# 🛡️ mcpshield

**1-second local security & supply-chain auditor for MCP configs (`.mcp.json`, `mcp.json`, `claude_desktop_config.json`) and Agent Skills (`SKILL.md`, `.cursor/rules/*.mdc`).**

[![CI](https://github.com/farryq/mcpshield/actions/workflows/ci.yml/badge.svg)](https://github.com/farryq/mcpshield/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node >= 20](https://img.shields.io/badge/Node-%3E%3D20-339933?logo=node.js&logoColor=white)](https://nodejs.org)

## What It Catches (100% Local, Zero Telemetry)
- **Tool-Poisoning & Prompt Injection** in `SKILL.md` / `.mdc` (hidden `<IMPORTANT>` tags, ignore-previous-instructions, stealth exfiltration directives)
- **Plaintext Secrets in MCP `env`** (hardcoded `sk-...`, `ghp_...`, `AKIA...`, Slack tokens)
- **Unpinned Supply-Chain Risk** (`npx -y pkg` without `@version` pinning)
- **Overprivileged Filesystem Access** (granting `/`, `~`, or `/etc` to MCP servers)
- **Unencrypted Remote HTTP Endpoints** (`http://` non-localhost SSE/HTTP MCP servers)

## Quick Start

```bash
# Preview immediately with realistic demo findings
npx @farryq/mcpshield --demo

# Audit current repository & fail CI on critical/high risks
npx @farryq/mcpshield . --fail-on-high

# Export standalone dark-mode HTML security report
npx @farryq/mcpshield . --format html --out mcpshield-report.html
```

## License

[MIT](LICENSE) © 2026 mcpshield contributors


## v0.6.0 Auto-Harden Workflow

Replace hardcoded API keys in `mcp.json` with `${ENV_VAR}` references and strip `NODE_TLS_REJECT_UNAUTHORIZED=0` in one command:

```bash
npx @farryq/mcpshield --harden .cursor/mcp.json -o .cursor/mcp.hardened.json
```
