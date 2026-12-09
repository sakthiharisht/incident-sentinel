# syntax=docker/dockerfile:1.7
# ---- build: resolve the locked environment with uv -------------------------------------------
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS build
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY data ./data
COPY evals ./evals
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev
# LiteLLM ships its proxy's admin dashboard (a Next.js bundle) and API-docs JS; we only use the SDK.
RUN site=/app/.venv/lib/python3.12/site-packages \
 && rm -rf "$site/litellm/proxy/_experimental/out" "$site"/litellm/proxy/scalar/*.js \
 && find "$site" -mindepth 2 -depth -type d \( -name tests -o -name test \) -exec rm -rf {} +

# ---- runtime: no build tooling, non-root ------------------------------------------------------
FROM python:3.12-slim-bookworm
RUN useradd --create-home --uid 10001 sentinel
WORKDIR /app
COPY --from=build --chown=sentinel:sentinel /app /app
ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    LITELLM_LOCAL_MODEL_COST_MAP=True
USER sentinel
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"
CMD ["sentinel", "serve", "--host", "0.0.0.0", "--port", "8000"]
