# Construction

FROM docker.io/library/python:3.13.14 AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential cmake ninja-build git \
    && rm -rf /var/lib/apt/lists/*

ENV OQS_INSTALL_PATH=/opt/oqs

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN python -c "import oqs"

# Création de l'image
FROM docker.io/library/python:3.13.14-slim

ENV OQS_INSTALL_PATH=/opt/oqs \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/oqs /opt/oqs

RUN useradd --create-home --uid 10001 app

WORKDIR /app
COPY --chown=app:app app/ app/
COPY --chown=app:app migrations/ migrations/
COPY --chown=app:app run.py .

USER app
EXPOSE 5000

CMD gunicorn --bind 0.0.0.0:${PORT:-5000} --workers 1 --threads 4 run:app
