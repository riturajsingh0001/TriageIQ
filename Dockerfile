FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN useradd --create-home --shell /bin/bash triageiq

COPY pyproject.toml README.md config.yaml ./
COPY src/ ./src/

RUN pip install --no-cache-dir . && chown -R triageiq:triageiq /app

USER triageiq

ENTRYPOINT ["triageiq"]
CMD ["--help"]
