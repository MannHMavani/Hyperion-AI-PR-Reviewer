# ==============================================================================
# Production Dockerfile for AI PR Reviewer Webhook Service
# Multi-stage security-hardened container running under non-root user
# ==============================================================================

FROM python:3.12-slim-bookworm

# Prevent python from buffering stdout/stderr and writing .pyc files
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PORT=8000

# Install required system dependencies (git for GitPython, curl for healthcheck)
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create dedicated non-root user for principle of least privilege
RUN groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -s /bin/bash -m appuser

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application source code and configurations
COPY src/ /app/src/
COPY tests/ /app/tests/

# Harden file permissions: set /app to 555 and /app/src files to 444, ensuring appuser cannot modify source code
RUN chown -R root:root /app && \
    chmod 555 /app && \
    chmod -R 555 /app/src && \
    find /app/src -type f -exec chmod 444 {} +

USER appuser

EXPOSE 8000

# Container Healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:${PORT}/health || exit 1

# Start FastAPI Webhook Server
CMD ["uvicorn", "src.pr_review_crew.webhook_server:app", "--host", "0.0.0.0", "--port", "8000"]
