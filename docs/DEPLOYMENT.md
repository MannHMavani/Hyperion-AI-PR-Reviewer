# 🚀 Production Deployment Guide — AI PR Reviewer

This guide walks you through deploying your automated Multi-Agent AI Code Reviewer to production so it runs 24/7 without needing your local machine or an ngrok tunnel.

---

## 🏗️ Architecture Overview

```mermaid
graph LR
    GH[GitHub PR Event] -->|HTTPS Webhook| RENDER[Cloud Web Service / Docker]
    RENDER -->|HMAC-SHA256 Auth| WS[FastAPI Webhook Server]
    WS -->|Bounded Concurrency| CREW[CrewAI Multi-Agent Pipeline]
    CREW -->|Security & Perf Analysis| LLM[Groq & Gemini APIs]
    CREW -->|Post Markdown Review| GHPR[GitHub PR Comments]
```

---

## Option 1: 1-Click Cloud Deployment via Render (Recommended - Free)

[Render](https://render.com) offers free Docker web service hosting with automatic HTTPS and zero maintenance.

### Step 1: Connect Your GitHub Repository
1. Log in to **[dashboard.render.com](https://dashboard.render.com)**.
2. Click **New +** ➔ **Blueprint**.
3. Select your repository: `MannHMavani/Hyperion-AI-PR-Reviewer`.
4. Render will automatically read [`render.yaml`](../render.yaml).

### Step 2: Configure Environment Variables
In the Render dashboard, populate the secrets from your local `.env`:

| Variable | Description |
|---|---|
| `GROQ_API_KEY` | Free API key from [console.groq.com](https://console.groq.com) |
| `GEMINI_API_KEY` | Free API key from [aistudio.google.com](https://aistudio.google.com) |
| `GITHUB_TOKEN` | PAT with `pull_requests:write` access (or GitHub App) |
| `GITHUB_WEBHOOK_SECRET` | Secret key used for HMAC validation |
| `GITHUB_APP_ID` | (Optional) GitHub App ID for multi-tenant installation mode |
| `GITHUB_APP_PRIVATE_KEY` | (Optional) GitHub App Private Key PEM for bot authentication |
| `FALLBACK_AGENT_MODEL` | Failover model (`gemini/gemini-3.5-flash-lite`) if 503 spike occurs |

### Step 3: Update GitHub Webhook URL
Render will give you a permanent live URL (e.g. `https://ai-pr-reviewer-xxxx.onrender.com`).
1. Go to your repo: **Settings ➔ Webhooks**.
2. Update the Payload URL to:
   ```text
   https://ai-pr-reviewer-xxxx.onrender.com/webhook
   ```
3. Set Content-Type to `application/json`.
4. Done! Your reviewer is now running 24/7 in the cloud.

---

## Option 2: Self-Hosted Docker Compose (VPS / Server)

If running on your own VPS (DigitalOcean, AWS EC2, Hetzner, etc.):

### Step 1: Clone and Configure
```bash
git clone https://github.com/MannHMavani/Hyperion-AI-PR-Reviewer.git
cd Hyperion-AI-PR-Reviewer
cp .env.example .env
# Edit .env with your actual tokens and secrets
nano .env
```

### Step 2: Start with Docker Compose
```bash
docker compose up -d --build
```

### Step 3: Verify Container Health
```bash
docker compose ps
curl http://localhost:8000/health
```

Expected output:
```json
{"status":"healthy","webhook_secret_set":true,"github_token_set":true,"cooldown_seconds":180,"active_cooldowns_tracked":0}
```

---

## 🛡️ Operational Best Practices

1. **Secret Rotation:** If you ever regenerate your `GITHUB_TOKEN` or `GITHUB_WEBHOOK_SECRET`, simply update the environment variable in your cloud dashboard or `.env` and restart the service.
2. **Rate Limit Throttling:** `MAX_CONCURRENT_REVIEWS=3` ensures that simultaneous PR webhooks are queued gracefully without exhausting free LLM quotas.
3. **Health Monitoring:** Point any uptime monitor (e.g., UptimeRobot, BetterStack) to `GET /health` to monitor service uptime.
