# ⚡ Hyperion · Autonomous AI Code Reviewer

> **Production-grade multi-agent pull request code review engine powered by CrewAI, Google Gemini, and Groq.**  
> Automatically audits security threats, algorithmic bottlenecks, and architectural health on every GitHub Pull Request.

[![Live Service](https://img.shields.io/badge/Render-Live%20Service-success?logo=render&logoColor=white)](https://hyperion-u8vc.onrender.com/health)
[![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## 🌐 Live Cloud Deployment

| Service | Endpoint URL | Status Check |
|---|---|---|
| **Base URL** | `https://hyperion-u8vc.onrender.com/` | `GET /` |
| **Health Check** | `https://hyperion-u8vc.onrender.com/health` | `GET /health` |
| **Webhook Ingestion** | `https://hyperion-u8vc.onrender.com/webhook` | `POST /webhook` |

---

## 🚀 How to Use with Any GitHub Repository

Hyperion supports two deployment modes: **1-Click GitHub App** (recommended for multi-tenant setups and zero collaborator requirements) or **Manual Webhooks** (for self-hosted instances).

---

### Option A: 1-Click GitHub App (Recommended)

Anyone—friends, teammates, or open-source collaborators—can add Hyperion to any public or private repository with **zero configuration and without adding any collaborators**:

1. **Visit the Hyperion GitHub App Page:**  
   👉 [**https://github.com/apps/hyperion-code-review**](https://github.com/apps/hyperion-code-review)
2. Click **Install**.
3. Select your personal account or organization.
4. Choose **All repositories** or pick specific repositories.
5. Click **Save / Install**.

That's it! 🎉  
On your next pull request, Hyperion will automatically authenticate using ephemeral, repository-scoped Installation Access Tokens, post initial comments, submit inline diff annotations, and listen for interactive `@hyperion-code-review` commands.

---

### Option B: Manual Webhook Setup (Self-Hosted / PAT Mode)

If you are running your own Hyperion server instance and prefer using a Personal Access Token (PAT):

#### Step 1: Open GitHub Webhook Settings
1. Navigate to your repository on GitHub (e.g. `https://github.com/your-org/your-repo`).
2. Go to **Settings** ➔ **Webhooks** (in the left sidebar).
3. Click the **Add webhook** button (confirm password/2FA if prompted).

#### Step 2: Configure the Webhook
Fill in the fields exactly as follows:

| Field | Configuration | Notes |
|---|---|---|
| **Payload URL** | `https://hyperion-u8vc.onrender.com/webhook` | Must include `/webhook` path |
| **Content type** | `application/json` | ⚠️ **Must be `application/json`** (not `form-urlencoded`) |
| **Secret** | `YOUR_GITHUB_WEBHOOK_SECRET` | Must match the `GITHUB_WEBHOOK_SECRET` configured on the server |
| **SSL verification** | `Enable SSL verification` | Enabled by default (Render provides free SSL) |

#### Step 3: Select Trigger Events
1. Under **"Which events would you like to trigger this webhook?"**, select:
   - 🔘 **Let me select individual events.**
2. Check the boxes for:
   - ✅ **Pull requests** *(Triggers on PR opened, synchronize/new push, reopened)*
   - ✅ **Issue comments** *(Enables `@hyperion-code-review` interactive bot commands in PR discussion)*
3. Ensure **Active** is checked.
4. Click **Add webhook**.

---

### Step 4: Verify & See It in Action
1. Open a new Pull Request in your repository (or push a commit to an existing PR).
2. Within **1–2 seconds**, Hyperion posts an initial acknowledgement:
   ```markdown
   ## ⚡ Hyperion Code Review
   > ⏳ **Reviewing your changes...**
   > 
   > Running 3 automated audits on this pull request:
   > - 🔒 Security — Checking for leaked secrets, vulnerabilities & injection risks
   > - ⚡ Performance — Spotting slow queries, memory leaks & blocking calls
   > - 🛠️ Code Health — Reviewing architecture, best practices & ready-to-use fixes
   ```
3. Once the multi-agent triad finishes synthesizing consensus (~15–30 seconds):
   - **Summary Review:** The comment is **automatically updated in-place** with health scores, executive summary, actionable findings, and turnkey fix prompts.
   - **📍 Inline Diff Reviews:** Annotations are posted directly onto the exact changed lines in the GitHub **Files changed** diff tab, featuring 1-click GitHub `Commit suggestion` buttons.

---

## 🤖 Interactive Bot Commands

Hyperion listens to PR comments and empowers developers to interact with the review crew directly from the PR thread:

| Command | Action | Description |
|---|---|---|
| `@hyperion-code-review review` | 🔄 **On-Demand Re-Audit** | Bypasses the cooldown cache and immediately re-evaluates the entire PR diff. |
| `@hyperion-code-review explain <query>` | 💬 **Interactive Q&A** | Answers questions about specific findings, security implications, or architectural tradeoffs. |
| `@hyperion-code-review apply-fixes` | 🛠️ **Automated Remediation PR** | Bundles all AST-safe fixes and companion unit tests into a dedicated branch and opens a Pull Request targeting your PR branch without modifying your working branch directly. |

> [!NOTE]
> **Zero Risk Remediation:** `@hyperion-code-review apply-fixes` never commits directly to your working branch. It creates a dedicated remediation branch (`hyperion/fixes-pr-<number>`) and submits a single Pull Request for your full review and verification.

---

## ⚙️ Environment Variables (Render Dashboard)

To ensure Hyperion can authenticate incoming webhooks and post reviews back to GitHub, the following environment variables can be configured under **Render Dashboard ➔ Environment**:

| Variable | Mode | Required | Description |
|---|:---:|:---:|---|
| `GITHUB_APP_ID` | App Mode | **Yes** | GitHub App ID (e.g., `5479605`) for multi-tenant installation auth. |
| `GITHUB_APP_PRIVATE_KEY` | App Mode | **Yes** | RSA Private Key PEM content (raw string or base64 encoded) for signing JWTs. |
| `GITHUB_APP_PRIVATE_KEY_PATH` | App Mode | Optional | Path to `.pem` private key file on disk (for local development). |
| `GITHUB_TOKEN` | PAT Mode | Fallback | Personal Access Token (classic or fine-grained) with `pull_requests:write` or `repo` permissions. |
| `GITHUB_WEBHOOK_SECRET` | Both | **Yes** | Secret string used for HMAC-SHA256 signature verification. |
| `GEMINI_API_KEY` | Both | **Yes** | Free API Key from [Google AI Studio](https://aistudio.google.com/) for running the multi-agent review crew. |
| `GROQ_API_KEY` | Both | Optional | Free API Key from [Groq Console](https://console.groq.com/) for high-speed synthesis. |
| `MAX_CONCURRENT_REVIEWS` | Both | Optional | Max simultaneous reviews (Default: `3`). Protects against LLM rate-limit exhaustion. |
| `WEBHOOK_COOLDOWN_SECONDS` | Both | Optional | Deduplication cooldown per PR (Default: `180`). Prevents redundant reviews on rapid push bursts. |
| `UPDATE_PR_DESCRIPTION` | Both | Optional | Automatically update PR description with AI summary (Default: `true`). |
| `UPDATE_PR_DESCRIPTION_MODE` | Both | Optional | Mode for updating PR description: `empty` (default, only updates when blank) or `always`. |

> [!WARNING]
> **SECURITY WARNING:** Ensure your `.env` file is added to your `.gitignore`. Never commit your `GITHUB_TOKEN`, `GITHUB_WEBHOOK_SECRET`, or AI API keys to version control.

---

## 🛡️ Enterprise Security & Architecture

```mermaid
flowchart TD
    GH["GitHub Pull Request Event"] -->|HTTPS POST| RENDER["Render Cloud Web Service"]
    RENDER -->|1. HMAC-SHA256 Auth| VAL{"Valid Signature?"}
    VAL -- No --> REJ["401 / 403 Rejected"]
    VAL -- Yes --> DEDUP{"Within 3-min Cooldown?"}
    DEDUP -- Yes --> SKP["200 Skipped: Cooldown Active"]
    DEDUP -- No --> INIT["Post Initial In-Progress Comment"]
    
    INIT --> CONCUR["Concurrency Control: Semaphore and Lock"]
    CONCUR --> DIFF["Fetch PR Diff via PinningTransport SSRF Defense"]
    DIFF --> CREW["CrewAI Multi-Agent Pipeline"]
    
    subgraph Triad [Multi-Agent Review Triad]
        SEC["🔒 Security Auditor: OWASP, SSRF, Auth"]
        PERF["⚡ Performance Optimizer: Bottlenecks, Loops"]
        LEAD["🏛️ Principal Architect: Health Scores and Fixes"]
        SEC --> LEAD
        PERF --> LEAD
    end
    
    CREW --> SEC
    CREW --> PERF
    LEAD --> EDIT["Edit Initial Comment In-Place"]
    EDIT --> GH_COMM["GitHub PR Review and Comments"]
```

### Key Security Defenses:
- **DNS-Pinning Transport:** Custom `PinningTransport` prevents Time-Of-Check to Time-Of-Use (TOCTOU) DNS rebinding and internal IP/cloud metadata SSRF attacks (`169.254.169.254`, loopbacks, private RFC-1918 subnets).
- **Constant-Time Verification:** Uses `hmac.compare_digest` to prevent cryptographic timing attacks.
- **In-Memory Cache & Resource Safety:** Bounded LRU cache (`@lru_cache(maxsize=1024)`) and bounded cooldown cache prevent Out-Of-Memory (OOM) resource exhaustion.
- **Hardened Containerization:** Non-root execution (`appuser`), read-only source file permissions (`444`), and container root permissions (`555`).

---

## ⚡ 24/7 Keep-Warm Automation

Render's free tier containers sleep after 15 minutes of inactivity. To eliminate cold starts (which could cause GitHub webhooks to time out), this repository includes an automated keep-alive workflow:

- [`.github/workflows/keep_alive.yml`](.github/workflows/keep_alive.yml) runs a lightweight cron job every **5 minutes** to ping `GET /health`.
- Keeps the container warm 24/7 with zero maintenance.

To test the health endpoint manually:
```bash
curl -X 'GET' \
  'https://hyperion-u8vc.onrender.com/health' \
  -H 'accept: */*'
```

Expected response:
```json
{
  "status": "healthy",
  "webhook_secret_set": true,
  "github_token_set": true,
  "cooldown_seconds": 180,
  "active_cooldowns_tracked": 0
}
```

---

## 💻 Local Development & Testing

### 1. Clone & Setup Virtual Environment
```bash
git clone https://github.com/MannHMavani/Hyperion-AI-PR-Reviewer.git
cd Hyperion-AI-PR-Reviewer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure Environment
```bash
cp .env.example .env
# Fill in GITHUB_TOKEN, GITHUB_WEBHOOK_SECRET, and GEMINI_API_KEY
```

### 3. Run Test Suite
```bash
pytest tests/ -v
```

### 4. Run Server Locally
```bash
uvicorn src.pr_review_crew.webhook_server:app --host 0.0.0.0 --port 3001 --reload
```

---

## 📄 License
This project is licensed under the [MIT License](LICENSE).
