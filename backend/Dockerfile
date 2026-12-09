# OnboardBridge API image. Build context is the repository root:
#   docker build -f backend/Dockerfile .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    APP_LLM_MODE=mock \
    APP_DEFAULT_PROFILE=ethena-compliance-saas \
    SEED=20261207 \
    DATABASE_URL=sqlite:////app/data/onboardbridge_demo.db

WORKDIR /app

COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend/ backend/
COPY scripts/ scripts/
COPY profiles/ profiles/
COPY evals/ evals/
COPY run.py ./

RUN useradd --create-home --uid 10001 app \
    && mkdir -p /app/data /app/evals/results \
    && chown -R app:app /app
USER app

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=6 \
  CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"

CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
