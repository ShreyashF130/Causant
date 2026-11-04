# apps/causant-sidecar/Dockerfile
# ==============================================================================
# CAUSANT NEURAL SIDECAR CONTAINER (SHARED-MEMORY INFERENCE ENGINE)
# ==============================================================================
# Multi-stage lightweight Python container with ONNX Runtime CPU.
# Serves DeBERTa-v3 (Zone 1) & MiniLM / Jev (Zone 4) over HTTP port 8090.
# ==============================================================================

FROM python:3.11-slim as base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8090 \
    HOST=0.0.0.0

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python requirements
RUN pip install --no-cache-dir \
    fastapi>=0.100.0 \
    uvicorn[standard]>=0.23.0 \
    pydantic>=2.0.0 \
    numpy>=1.24.0 \
    onnxruntime>=1.16.0 \
    tokenizers>=0.14.0 \
    httpx>=0.25.0

# Copy Causant Core source
COPY packages/causant-core /app/packages/causant-core
RUN pip install --no-cache-dir -e /app/packages/causant-core

# Pre-download / pre-warm model weights cache location
ENV CAUSANT_MODELS_DIR=/app/models
RUN mkdir -p /app/models

EXPOSE 8090

HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8090/health || exit 1

ENTRYPOINT ["python", "-m", "causant.sidecar_server", "--host", "0.0.0.0", "--port", "8090"]

