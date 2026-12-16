FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
RUN mkdir -p /run/artex && chmod 0555 /run/artex
COPY tools_sdk/ /opt/tools_sdk/
ENV PYTHONPATH=/opt
USER 65534:65534

CMD ["python", "-c", "print('ARTEX-Lite sandbox ready')"]
