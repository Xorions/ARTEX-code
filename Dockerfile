FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends docker.io \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY config ./config
COPY docs ./docs
COPY src ./src
COPY sandbox_env ./sandbox_env
RUN pip install --no-cache-dir uv
RUN uv pip install --system --no-cache .

CMD ["python", "-m", "src.main"]
