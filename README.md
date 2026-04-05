# 🔐 GitHub Secret Scanner + AI Remediation Agent

Automatically scans all public repositories of a GitHub account for leaked credentials (API keys, tokens, passwords) and uses an autonomous AI agent to remediate findings.

## How it works

```
N8N (daily cron 06:00)
    └── GET /scan-and-analyze
            ├── TruffleHog scans all public repos
            ├── Sends detailed Slack report
            └── If findings > 0 → spawns AI agent
                    └── Claude Sonnet (autonomous loop)
                            ├── Verify if secret still exists in current code
                            ├── Remove via automated commit
                            ├── Add file to .gitignore
                            ├── Clean git history (filter-repo + force push)
                            ├── Create GitHub issue documenting the incident
                            └── Send final Slack report (@mention if critical pending)
```

## Features

- **Full history scan** — TruffleHog scans every commit, not just current code
- **Live verification** — confirms if leaked credentials are still active
- **Autonomous remediation** — Claude AI agent removes secrets, updates `.gitignore`, cleans history
- **Detailed Slack reports** — file, line number, commit link, and remediation steps per secret type
- **Escalation** — mentions the responsible person if human intervention is needed
- **GitHub issue trail** — every incident is documented for traceability

## Stack

- [TruffleHog](https://github.com/trufflesecurity/trufflehog) — secret detection
- [N8N](https://n8n.io) — scheduling and orchestration (self-hosted)
- Node.js — internal scanner API
- Python + [Anthropic SDK](https://github.com/anthropic/anthropic-sdk-python) — autonomous AI agent (Claude Sonnet)
- GitHub API — commits, issues, history cleanup
- Slack API — notifications and reports

---

## Setup

### Prerequisites

- Ubuntu VPS
- N8N self-hosted instance
- GitHub Personal Access Token (`repo` scope)
- Anthropic API key
- Slack Bot Token (`chat:write`, `chat:write.public` scopes)

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/github-secret-scanner.git
cd github-secret-scanner
```

### 2. Configure environment variables

```bash
cp .env.example .env
nano .env  # fill in your credentials
```

### 3. Run setup on the VPS

```bash
cd vps
chmod +x setup.sh
./setup.sh
```

### 4. Configure PM2

```bash
cp vps/ecosystem.config.example.js /opt/scanner-api/ecosystem.config.js
nano /opt/scanner-api/ecosystem.config.js  # fill in your credentials

cd /opt/scanner-api
pm2 start ecosystem.config.js
pm2 save
pm2 startup
```

### 5. Test the API

```bash
# Scan only
curl http://localhost:3099/scan

# Scan + trigger agent if findings detected
curl http://localhost:3099/scan-and-analyze

# Manually trigger agent with custom findings
curl -X POST http://localhost:3099/analyze \
  -H "Content-Type: application/json" \
  -d '{"findings": []}'
```

### 6. Configure N8N

Import the workflow from `docs/n8n-workflow.json` into your N8N instance, or create it manually:

| Node | Type | Config |
|---|---|---|
| Schedule Trigger | Cron | `0 6 * * *` |
| Executar Scanner | HTTP Request GET | `http://DOCKER_BRIDGE_IP:3099/scan-and-analyze` |
| Formatar Mensagem | Code | See `docs/n8n-code-node.js` |
| Tem segredos? | IF | `has_findings == true` |
| Slack - Alerta | HTTP Request POST | `https://slack.com/api/chat.postMessage` |
| Slack - Tudo Limpo | HTTP Request POST | `https://slack.com/api/chat.postMessage` |

> **Note:** N8N calls the VPS via the Docker bridge IP (usually `172.17.x.x` — run `ip route | grep docker` on the VPS to find yours). Adjust if your setup differs.

---

## Agent capabilities

The AI agent (Claude Sonnet) has 6 tools available:

| Tool | Description |
|---|---|
| `verificar_arquivo_atual` | Check if secret still exists in HEAD |
| `remover_segredo_do_arquivo` | Remove secret via automated commit |
| `adicionar_ao_gitignore` | Add file to `.gitignore` |
| `limpar_historico_git` | Remove file from entire git history (irreversible) |
| `criar_issue_github` | Create security incident issue |
| `enviar_relatorio_slack` | Send final report to Slack |

---

## Slack report examples

**All clear:**
```
✅ GitHub Secret Scanner - 2026-04-05 06:00
No secrets found in 12 public repositories.
```

**Finding detected:**
```
🚨 SECURITY REPORT — GitHub Secret Scanner
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📅 Date: 2026-04-05 06:00
📦 Repos scanned: 12
🔴 Critical (verified active): 1
🟡 Possible (pattern match): 2

1/3 🔴 CRITICAL — Verified active credential
• Type: AWS
• Repo: user/my-project
  🔗 https://github.com/user/my-project
• File: src/config.js (line 42)
  🔗 https://github.com/user/my-project/blob/abc1234/src/config.js#L42
• Commit: abc1234
• Status: ⚠️ Key confirmed ACTIVE

⚡ REMEDIATION:
  1. Revoke at console.aws.amazon.com/iam
  2. Audit CloudTrail for unauthorized usage
  3. Remove from history: git filter-repo
  4. Create new key and update all systems
```

---

## Logs

```bash
# Real-time PM2 logs
pm2 logs scanner-api

# Agent execution history
tail -f /var/log/cybersec-agent.log
```

---

## Security notes

- **Never commit `.env`** — it is in `.gitignore` by default
- **Never commit `ecosystem.config.js`** — it is in `.gitignore` by default
- The scanner API runs on an internal port (3099) — do not expose it publicly
- The `limpar_historico_git` tool performs a force push — use with caution on shared branches
- GitHub token expires in 90 days — rotate it and update `ecosystem.config.js`

---

## License

MIT
