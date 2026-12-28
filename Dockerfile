FROM python:3.12-slim-bookworm@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/opt/venv \
    PATH=/opt/venv/bin:$PATH \
    DISPLAY=:99 \
    TRACKING_ACCEPT_INSECURE_CERTS=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium \
      chromium-driver \
      fonts-dejavu-core \
      fonts-liberation \
      tini \
      xauth \
      xvfb \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv "$VIRTUAL_ENV"
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app
RUN python -c "import sys; sys.path.insert(0, '/app/src'); from utils import get_disconnect_domains, get_easyprivacy_rules; get_easyprivacy_rules(); get_disconnect_domains()" \
    && useradd --create-home --uid 1000 crawler \
    && mkdir -p /work/runs \
    && mkdir -p /tmp/.X11-unix \
    && chmod 1777 /tmp/.X11-unix \
    && chown -R crawler:crawler /work

USER crawler
ENTRYPOINT ["/usr/bin/tini", "--", "/bin/sh", "/app/scripts/container_entrypoint.sh"]
CMD ["python", "scripts/worker.py"]
