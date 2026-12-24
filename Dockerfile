FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    QUOLL_UI_HOST=0.0.0.0 \
    QUOLL_DATA_DIR=/data

WORKDIR /app

COPY requirements-server.txt ./
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir -r requirements-server.txt \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/* /root/.cache /tmp/*

COPY quoll ./quoll

RUN mkdir -p /data

EXPOSE 8001

CMD ["python", "-m", "quoll", "--no-window"]
