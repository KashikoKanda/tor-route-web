FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    TORWEB_DIR=/tmp/torweb

RUN apt-get update \
 && apt-get install -y --no-install-recommends tor ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY torweb.py extension.zip ./

EXPOSE 10000
CMD ["python3", "torweb.py"]
