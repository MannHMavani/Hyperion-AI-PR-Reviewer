"""
Dashboard HTML Generator for Hyperion AI PR Reviewer.
Renders an executive, dark-mode real-time audit dashboard with glassmorphism,
KPI cards, chronological review feed, live sync controls, and an interactive diff sandbox.
Built with zero heavy client build dependencies (Vanilla CSS + modern ES6).
"""

def get_dashboard_html() -> str:
    """Returns the standalone HTML5 document for the Hyperion Web Dashboard."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Hyperion · AI Code Review Dashboard</title>
  <meta name="description" content="Autonomous multi-agent pull request review dashboard for security, performance, and code health.">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg-base: #07090e;
      --bg-surface: #0e121b;
      --bg-card: rgba(20, 26, 38, 0.7);
      --bg-glass: rgba(255, 255, 255, 0.03);
      --border-subtle: rgba(255, 255, 255, 0.08);
      --border-active: rgba(6, 182, 212, 0.4);
      --text-main: #f1f5f9;
      --text-muted: #94a3b8;
      --accent-cyan: #06b6d4;
      --accent-purple: #8b5cf6;
      --status-pass: #10b981;
      --status-fail: #ef4444;
      --status-warn: #f59e0b;
    }

    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    body {
      background-color: var(--bg-base);
      color: var(--text-main);
      font-family: 'Outfit', -apple-system, BlinkMacSystemFont, sans-serif;
      min-height: 100vh;
      overflow-x: hidden;
      background-image: 
        radial-gradient(circle at 15% 15%, rgba(6, 182, 212, 0.08) 0%, transparent 40%),
        radial-gradient(circle at 85% 85%, rgba(139, 92, 246, 0.08) 0%, transparent 40%);
    }

    .container {
      max-width: 1400px;
      margin: 0 auto;
      padding: 2rem 1.5rem;
    }

    /* Top Navigation */
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 2.5rem;
      padding-bottom: 1.5rem;
      border-bottom: 1px solid var(--border-subtle);
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 0.85rem;
    }

    .brand-icon {
      width: 44px;
      height: 44px;
      background: linear-gradient(135deg, var(--accent-cyan), var(--accent-purple));
      border-radius: 12px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 1.5rem;
      box-shadow: 0 0 20px rgba(6, 182, 212, 0.3);
    }

    .brand-title h1 {
      font-size: 1.45rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      background: linear-gradient(to right, #fff, #94a3b8);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }

    .brand-title p {
      font-size: 0.8rem;
      color: var(--text-muted);
    }

    .header-actions {
      display: flex;
      align-items: center;
      gap: 1rem;
    }

    .status-badge {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.4rem 0.85rem;
      background: rgba(16, 185, 129, 0.1);
      border: 1px solid rgba(16, 185, 129, 0.25);
      border-radius: 9999px;
      font-size: 0.8rem;
      font-weight: 500;
      color: var(--status-pass);
    }

    .status-dot {
      width: 8px;
      height: 8px;
      background: var(--status-pass);
      border-radius: 50%;
      animation: pulse 2s infinite;
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.5; transform: scale(0.85); }
    }

    .btn {
      padding: 0.55rem 1.15rem;
      border-radius: 8px;
      font-family: inherit;
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      transition: all 0.2s ease;
      text-decoration: none;
    }

    .btn-primary {
      background: linear-gradient(135deg, var(--accent-cyan), #0284c7);
      color: #07090e;
      border: none;
      box-shadow: 0 4px 15px rgba(6, 182, 212, 0.25);
    }

    .btn-primary:hover {
      box-shadow: 0 6px 20px rgba(6, 182, 212, 0.4);
      transform: translateY(-1px);
    }

    .btn-outline {
      background: var(--bg-glass);
      color: var(--text-main);
      border: 1px solid var(--border-subtle);
    }

    .btn-outline:hover {
      border-color: var(--accent-cyan);
      background: rgba(6, 182, 212, 0.05);
    }

    /* KPI Metric Cards */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 1.25rem;
      margin-bottom: 2.5rem;
    }

    .kpi-card {
      background: var(--bg-card);
      border: 1px solid var(--border-subtle);
      border-radius: 14px;
      padding: 1.35rem 1.5rem;
      backdrop-filter: blur(12px);
      transition: border-color 0.2s ease, transform 0.2s ease;
      position: relative;
      overflow: hidden;
    }

    .kpi-card:hover {
      border-color: var(--border-active);
      transform: translateY(-2px);
    }

    .kpi-title {
      font-size: 0.8rem;
      font-weight: 500;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      margin-bottom: 0.6rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }

    .kpi-value {
      font-size: 2.1rem;
      font-weight: 800;
      letter-spacing: -0.03em;
      line-height: 1;
      margin-bottom: 0.45rem;
    }

    .kpi-subtext {
      font-size: 0.8rem;
      color: var(--text-muted);
    }

    /* Main Grid Layout */
    .dashboard-layout {
      display: grid;
      grid-template-columns: 1fr 400px;
      gap: 1.75rem;
    }

    @media (max-width: 1024px) {
      .dashboard-layout {
        grid-template-columns: 1fr;
      }
    }

    /* Section Styling */
    .section-card {
      background: var(--bg-card);
      border: 1px solid var(--border-subtle);
      border-radius: 16px;
      padding: 1.5rem;
      backdrop-filter: blur(12px);
      margin-bottom: 1.75rem;
    }

    .section-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 1.25rem;
    }

    .section-title {
      font-size: 1.15rem;
      font-weight: 700;
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }

    /* Search & Filter Bar */
    .filter-bar {
      display: flex;
      gap: 0.75rem;
      margin-bottom: 1.25rem;
    }

    .search-input {
      flex: 1;
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: 8px;
      padding: 0.55rem 0.85rem;
      color: var(--text-main);
      font-family: inherit;
      font-size: 0.85rem;
      outline: none;
      transition: border-color 0.2s;
    }

    .search-input:focus {
      border-color: var(--accent-cyan);
    }

    /* Custom Dropdown Styling */
    .custom-dropdown-container {
      position: relative;
      min-width: 200px;
      user-select: none;
    }

    .custom-dropdown-trigger {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: 8px;
      padding: 0.55rem 0.9rem;
      color: var(--text-main);
      font-family: inherit;
      font-size: 0.85rem;
      font-weight: 500;
      cursor: pointer;
      transition: all 0.2s cubic-bezier(0.16, 1, 0.3, 1);
    }

    .custom-dropdown-trigger:hover,
    .custom-dropdown-container.open .custom-dropdown-trigger {
      border-color: var(--accent-cyan);
      background: rgba(20, 26, 38, 0.9);
      box-shadow: 0 0 16px rgba(6, 182, 212, 0.16);
    }

    .trigger-content {
      display: flex;
      align-items: center;
      gap: 0.6rem;
    }

    .custom-dropdown-trigger .chevron {
      width: 14px;
      height: 14px;
      color: var(--text-muted);
      transition: transform 0.25s cubic-bezier(0.16, 1, 0.3, 1), color 0.2s;
    }

    .custom-dropdown-container.open .custom-dropdown-trigger .chevron {
      transform: rotate(180deg);
      color: var(--accent-cyan);
    }

    .custom-dropdown-menu {
      position: absolute;
      top: calc(100% + 6px);
      right: 0;
      min-width: 100%;
      background: rgba(14, 18, 27, 0.96);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border: 1px solid rgba(255, 255, 255, 0.12);
      border-radius: 10px;
      box-shadow: 0 14px 34px rgba(0, 0, 0, 0.6), 0 0 0 1px rgba(6, 182, 212, 0.18);
      z-index: 100;
      padding: 5px;
      opacity: 0;
      visibility: hidden;
      transform: translateY(-8px) scale(0.97);
      transition: opacity 0.18s cubic-bezier(0.16, 1, 0.3, 1),
                  transform 0.18s cubic-bezier(0.16, 1, 0.3, 1),
                  visibility 0.18s;
      pointer-events: none;
    }

    .custom-dropdown-container.open .custom-dropdown-menu {
      opacity: 1;
      visibility: visible;
      transform: translateY(0) scale(1);
      pointer-events: auto;
    }

    .custom-dropdown-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      padding: 0.6rem 0.8rem;
      border-radius: 6px;
      font-size: 0.84rem;
      color: var(--text-muted);
      cursor: pointer;
      transition: all 0.15s ease;
      font-weight: 500;
    }

    .custom-dropdown-item:hover {
      background: rgba(255, 255, 255, 0.07);
      color: var(--text-main);
      transform: translateX(3px);
    }

    .custom-dropdown-item.selected {
      background: rgba(6, 182, 212, 0.14);
      color: #ffffff;
      font-weight: 600;
    }

    .item-label-group {
      display: flex;
      align-items: center;
      gap: 0.6rem;
    }

    .status-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      flex-shrink: 0;
    }

    .dot-all {
      background: #94a3b8;
      box-shadow: 0 0 6px rgba(148, 163, 184, 0.5);
    }

    .dot-approve {
      background: var(--status-pass);
      box-shadow: 0 0 8px rgba(16, 185, 129, 0.7);
    }

    .dot-changes {
      background: var(--status-fail);
      box-shadow: 0 0 8px rgba(239, 68, 68, 0.7);
    }

    .item-check {
      color: var(--accent-cyan);
      font-size: 0.85rem;
      opacity: 0;
      transform: scale(0.6);
      transition: all 0.15s cubic-bezier(0.16, 1, 0.3, 1);
    }

    .custom-dropdown-item.selected .item-check {
      opacity: 1;
      transform: scale(1);
    }

    /* Feed Items */
    .feed-list {
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }

    .feed-item {
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: 12px;
      padding: 1.15rem 1.25rem;
      transition: all 0.2s ease;
      cursor: pointer;
    }

    .feed-item:hover {
      border-color: rgba(255, 255, 255, 0.2);
      transform: translateX(3px);
    }

    .feed-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 0.5rem;
    }

    .feed-repo {
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.85rem;
      font-weight: 600;
      color: var(--accent-cyan);
    }

    .feed-badge {
      padding: 0.25rem 0.6rem;
      border-radius: 6px;
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }

    .badge-approve {
      background: rgba(16, 185, 129, 0.15);
      color: var(--status-pass);
      border: 1px solid rgba(16, 185, 129, 0.3);
    }

    .badge-request-changes {
      background: rgba(239, 68, 68, 0.15);
      color: var(--status-fail);
      border: 1px solid rgba(239, 68, 68, 0.3);
    }

    .badge-comment {
      background: rgba(245, 158, 11, 0.15);
      color: var(--status-warn);
      border: 1px solid rgba(245, 158, 11, 0.3);
    }

    .feed-summary {
      font-size: 0.88rem;
      color: #cbd5e1;
      line-height: 1.45;
      margin-bottom: 0.85rem;
    }

    .feed-meta {
      display: flex;
      align-items: center;
      gap: 1.25rem;
      font-size: 0.78rem;
      color: var(--text-muted);
      border-top: 1px solid rgba(255, 255, 255, 0.05);
      padding-top: 0.65rem;
    }

    .feed-meta span {
      display: flex;
      align-items: center;
      gap: 0.35rem;
    }

    /* Sandbox Form */
    .sandbox-textarea {
      width: 100%;
      height: 140px;
      background: var(--bg-surface);
      border: 1px solid var(--border-subtle);
      border-radius: 8px;
      padding: 0.75rem;
      color: var(--text-main);
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.8rem;
      resize: vertical;
      outline: none;
      margin-bottom: 0.85rem;
    }

    .sandbox-textarea:focus {
      border-color: var(--accent-cyan);
    }

    .pill-info {
      background: rgba(6, 182, 212, 0.08);
      border: 1px solid rgba(6, 182, 212, 0.2);
      border-radius: 8px;
      padding: 0.75rem 1rem;
      font-size: 0.78rem;
      color: #cbd5e1;
      line-height: 1.4;
      margin-bottom: 1rem;
    }

    .loading-spinner {
      display: inline-block;
      width: 16px;
      height: 16px;
      border: 2px solid rgba(255,255,255,0.3);
      border-radius: 50%;
      border-top-color: #fff;
      animation: spin 0.8s linear infinite;
    }

    @keyframes spin {
      to { transform: rotate(360deg); }
    }
  </style>
</head>
<body>
  <div class="container">
    <!-- Top Header -->
    <header>
      <div class="brand">
        <div class="brand-icon">⚡</div>
        <div class="brand-title">
          <h1>Hyperion Code Review</h1>
          <p>Autonomous Multi-Agent PR Review & Taint Analysis Engine</p>
        </div>
      </div>
      <div class="header-actions">
        <div class="status-badge" id="system-status">
          <span class="status-dot"></span>
          <span>Engine Active</span>
        </div>
        <button class="btn btn-outline" id="sync-btn" onclick="syncFromGitHub()">
          <span id="sync-icon">🔄</span> Sync GitHub
        </button>
        <a href="https://github.com/apps/hyperion-code-review" target="_blank" class="btn btn-primary">
          Install App ↗
        </a>
      </div>
    </header>

    <!-- KPI Metric Cards -->
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-title">
          <span>Total Reviews</span>
          <span>📊</span>
        </div>
        <div class="kpi-value" id="kpi-total">0</div>
        <div class="kpi-subtext" id="kpi-total-sub">100% automated multi-agent audits</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-title">
          <span>Approval Rate</span>
          <span>🛡️</span>
        </div>
        <div class="kpi-value" id="kpi-rate" style="color: var(--status-pass)">100%</div>
        <div class="kpi-subtext" id="kpi-rate-sub">0 changes requested</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-title">
          <span>Avg Health Scores</span>
          <span>⚡</span>
        </div>
        <div class="kpi-value" id="kpi-health" style="color: var(--accent-cyan)">100</div>
        <div class="kpi-subtext" id="kpi-health-sub">Security: 100 · Performance: 100</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-title">
          <span>Pipeline Speed</span>
          <span>⏱️</span>
        </div>
        <div class="kpi-value" id="kpi-latency">0.0s</div>
        <div class="kpi-subtext">Avg end-to-end review latency</div>
      </div>
    </div>

    <!-- Main Content Layout -->
    <div class="dashboard-layout">
      <!-- Left Column: Chronological Audit Feed -->
      <div>
        <div class="section-card">
          <div class="section-header">
            <div class="section-title">
              <span>📜 Recent PR Audits</span>
              <span id="audit-count" style="font-size: 0.85rem; color: var(--text-muted); font-weight: 400;">(0 items)</span>
            </div>
          </div>

          <!-- Filter / Search -->
          <div class="filter-bar">
            <input type="text" id="search-box" class="search-input" placeholder="Search by repository or keyword..." oninput="filterAudits()">
            
            <!-- Enhanced Custom Glassmorphism Dropdown -->
            <div class="custom-dropdown-container" id="verdict-dropdown">
              <input type="hidden" id="verdict-filter" value="ALL">
              <div class="custom-dropdown-trigger" onclick="toggleVerdictDropdown(event)">
                <div class="trigger-content" id="dropdown-trigger-content">
                  <span class="status-dot dot-all"></span>
                  <span id="dropdown-label">All Verdicts</span>
                </div>
                <svg class="chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                  <polyline points="6 9 12 15 18 9"></polyline>
                </svg>
              </div>
              <div class="custom-dropdown-menu">
                <div class="custom-dropdown-item selected" data-value="ALL" onclick="selectVerdict('ALL', 'All Verdicts', 'dot-all', this)">
                  <div class="item-label-group">
                    <span class="status-dot dot-all"></span>
                    <span>All Verdicts</span>
                  </div>
                  <span class="item-check">✓</span>
                </div>
                <div class="custom-dropdown-item" data-value="APPROVE" onclick="selectVerdict('APPROVE', 'Approved Only', 'dot-approve', this)">
                  <div class="item-label-group">
                    <span class="status-dot dot-approve"></span>
                    <span>Approved Only</span>
                  </div>
                  <span class="item-check">✓</span>
                </div>
                <div class="custom-dropdown-item" data-value="REQUEST_CHANGES" onclick="selectVerdict('REQUEST_CHANGES', 'Changes Requested', 'dot-changes', this)">
                  <div class="item-label-group">
                    <span class="status-dot dot-changes"></span>
                    <span>Changes Requested</span>
                  </div>
                  <span class="item-check">✓</span>
                </div>
              </div>
            </div>
          </div>

          <!-- Feed Container -->
          <div class="feed-list" id="feed-container">
            <div style="text-align: center; padding: 3rem 1rem; color: var(--text-muted);">
              <p style="font-size: 1.1rem; margin-bottom: 0.5rem;">Awaiting PR Reviews</p>
              <p style="font-size: 0.85rem;">Incoming webhooks will populate here live, or click <b>Sync GitHub</b> to pull historical reviews.</p>
            </div>
          </div>
        </div>
      </div>

      <!-- Right Column: Sandbox & Architecture Info -->
      <div>
        <!-- Interactive Diff Sandbox -->
        <div class="section-card">
          <div class="section-header">
            <div class="section-title">🧪 Live Review Sandbox</div>
          </div>
          <p style="font-size: 0.82rem; color: var(--text-muted); margin-bottom: 0.85rem;">
            Test the 3-agent review crew on any unified git diff directly in your browser:
          </p>
          <textarea id="sandbox-diff" class="sandbox-textarea" placeholder="diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -10,2 +10,2 @@
-  return eval(user_input)
+  return safe_handler(user_input)"></textarea>
          <button class="btn btn-primary" id="sandbox-btn" style="width: 100%; justify-content: center;" onclick="runSandboxReview()">
            ⚡ Run CrewAI Review
          </button>
          <div id="sandbox-result" style="display: none; margin-top: 1rem; font-size: 0.82rem; padding: 0.85rem; background: var(--bg-surface); border-radius: 8px; border: 1px solid var(--border-subtle);"></div>
        </div>

        <!-- Render Free Tier Architecture Card -->
        <div class="section-card">
          <div class="section-header">
            <div class="section-title">🛡️ System Architecture</div>
          </div>
          <div class="pill-info">
            <b>🧠 Zero Database Compliant:</b><br>
            All review stats are stored in an in-memory ring buffer (50 items max) and automatically synchronized on container boot from GitHub's REST API.
          </div>
          <div class="pill-info" style="background: rgba(16, 185, 129, 0.06); border-color: rgba(16, 185, 129, 0.2);">
            <b>☁️ Render Free Tier Optimized:</b><br>
            • Memory Footprint: &lt; 250 MB (safe for 512MB RAM)<br>
            • Startup Cold Start Sync: Active<br>
            • 3-Agent Sequential Crew: Ready
          </div>
        </div>
      </div>
    </div>
  </div>

  <script>
    let allReviews = [];

    async function loadDashboard() {
      try {
        const resp = await fetch('/api/dashboard/stats');
        if (!resp.ok) return;
        const data = await resp.json();
        
        // Update KPIs
        const stats = data.stats || {};
        document.getElementById('kpi-total').textContent = stats.total_reviews || 0;
        document.getElementById('kpi-rate').textContent = (stats.approval_rate_pct || 100) + '%';
        document.getElementById('kpi-health').textContent = Math.round(stats.avg_security_score || 100);
        document.getElementById('kpi-health-sub').textContent = `Security: ${Math.round(stats.avg_security_score || 100)} · Perf: ${Math.round(stats.avg_performance_score || 100)}`;
        document.getElementById('kpi-latency').textContent = (stats.avg_latency_sec || 0).toFixed(1) + 's';
        document.getElementById('kpi-rate-sub').textContent = `${stats.changes_requested_count || 0} changes requested`;

        allReviews = data.reviews || [];
        document.getElementById('audit-count').textContent = `(${allReviews.length} items)`;
        renderReviews(allReviews);
      } catch (err) {
        console.error('Failed to load dashboard stats:', err);
      }
    }

    function renderReviews(reviews) {
      const container = document.getElementById('feed-container');
      if (!reviews || reviews.length === 0) {
        container.innerHTML = `
          <div style="text-align: center; padding: 3rem 1rem; color: var(--text-muted);">
            <p style="font-size: 1.1rem; margin-bottom: 0.5rem;">No Reviews Found</p>
            <p style="font-size: 0.85rem;">Click <b>Sync GitHub</b> to pull past reviews from your repositories.</p>
          </div>`;
        return;
      }

      container.innerHTML = reviews.map(r => {
        const isApprove = r.merge_recommendation === 'APPROVE';
        const badgeClass = isApprove ? 'badge-approve' : (r.merge_recommendation === 'REQUEST_CHANGES' ? 'badge-request-changes' : 'badge-comment');
        const badgeText = isApprove ? '✅ Approved' : (r.merge_recommendation === 'REQUEST_CHANGES' ? '🚨 Changes Requested' : '💬 Commented');
        const linesDelta = (r.total_additions || r.total_deletions) ? `+${r.total_additions || 0} / -${r.total_deletions || 0}` : 'Hunks Audited';

        return `
          <div class="feed-item" onclick="window.open('${r.html_url || '#'}', '_blank')">
            <div class="feed-top">
              <span class="feed-repo">${r.repo_name} #${r.pr_number}</span>
              <span class="feed-badge ${badgeClass}">${badgeText}</span>
            </div>
            <div class="feed-summary">${escapeHtml(r.pr_summary || 'Review completed successfully.')}</div>
            <div class="feed-meta">
              <span>🛡️ Security: <b>${r.security_score}/100</b></span>
              <span>⚡ Perf: <b>${r.performance_score}/100</b></span>
              <span>📂 ${linesDelta}</span>
              <span>⏱️ ${r.duration_sec ? r.duration_sec.toFixed(1) + 's' : 'Automated'}</span>
            </div>
          </div>
        `;
      }).join('');
    }

    function filterAudits() {
      const query = document.getElementById('search-box').value.toLowerCase();
      const verdict = document.getElementById('verdict-filter').value;

      const filtered = allReviews.filter(r => {
        const matchesQuery = (r.repo_name && r.repo_name.toLowerCase().includes(query)) ||
                             (r.pr_summary && r.pr_summary.toLowerCase().includes(query)) ||
                             (r.pr_number && String(r.pr_number).includes(query));
        const matchesVerdict = (verdict === 'ALL') || (r.merge_recommendation === verdict);
        return matchesQuery && matchesVerdict;
      });

      renderReviews(filtered);
    }

    function toggleVerdictDropdown(event) {
      event.stopPropagation();
      const dd = document.getElementById('verdict-dropdown');
      if (dd) dd.classList.toggle('open');
    }

    function selectVerdict(val, label, dotClass, element) {
      document.getElementById('verdict-filter').value = val;
      
      const triggerContent = document.getElementById('dropdown-trigger-content');
      triggerContent.innerHTML = `<span class="status-dot ${dotClass}"></span><span id="dropdown-label">${label}</span>`;
      
      const items = document.querySelectorAll('.custom-dropdown-item');
      items.forEach(item => item.classList.remove('selected'));
      element.classList.add('selected');
      
      const dd = document.getElementById('verdict-dropdown');
      if (dd) dd.classList.remove('open');
      
      filterAudits();
    }

    // Close dropdown on outside click or Escape key
    document.addEventListener('click', (e) => {
      const dd = document.getElementById('verdict-dropdown');
      if (dd && !dd.contains(e.target)) {
        dd.classList.remove('open');
      }
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        const dd = document.getElementById('verdict-dropdown');
        if (dd) dd.classList.remove('open');
      }
    });

    async function syncFromGitHub() {
      const btn = document.getElementById('sync-btn');
      const icon = document.getElementById('sync-icon');
      btn.disabled = true;
      icon.innerHTML = '<span class="loading-spinner"></span>';

      try {
        const resp = await fetch('/api/dashboard/sync', { method: 'POST' });
        const res = await resp.json();
        await loadDashboard();
      } catch (err) {
        console.error('Sync failed:', err);
      } finally {
        btn.disabled = false;
        icon.textContent = '🔄';
      }
    }

    async function runSandboxReview() {
      const diff = document.getElementById('sandbox-diff').value.trim();
      if (!diff) {
        alert('Please paste a git diff to analyze.');
        return;
      }

      const btn = document.getElementById('sandbox-btn');
      const resultDiv = document.getElementById('sandbox-result');
      btn.disabled = true;
      btn.innerHTML = '<span class="loading-spinner"></span> Auditing Diff with 3 Agents...';
      resultDiv.style.display = 'block';
      resultDiv.innerHTML = '<span style="color: var(--accent-cyan);">⏳ Running Security Auditor, Performance Optimizer & Lead Architect...</span>';

      try {
        const resp = await fetch('/api/dashboard/sandbox', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ diff_content: diff })
        });
        const data = await resp.json();
        if (data.status === 'success') {
          const out = data.review;
          resultDiv.innerHTML = `
            <div style="font-weight: 700; margin-bottom: 0.5rem; color: var(--status-pass)">
              Verdict: ${out.merge_recommendation} (Security: ${out.security_score}/100, Perf: ${out.performance_score}/100)
            </div>
            <p style="margin-bottom: 0.5rem; line-height: 1.4;">${escapeHtml(out.pr_summary)}</p>
            <div style="font-size: 0.75rem; color: var(--text-muted);">Issues detected: ${out.issues ? out.issues.length : 0}</div>
          `;
          await loadDashboard();
        } else {
          resultDiv.innerHTML = `<span style="color: var(--status-fail);">Error: ${escapeHtml(data.detail || 'Review failed')}</span>`;
        }
      } catch (err) {
        resultDiv.innerHTML = `<span style="color: var(--status-fail);">Network error: ${escapeHtml(err.message)}</span>`;
      } finally {
        btn.disabled = false;
        btn.innerHTML = '⚡ Run CrewAI Review';
      }
    }

    function escapeHtml(str) {
      if (!str) return '';
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    // Auto-refresh every 30 seconds
    document.addEventListener('DOMContentLoaded', () => {
      loadDashboard();
      setInterval(loadDashboard, 30000);
    });
  </script>
</body>
</html>
"""
