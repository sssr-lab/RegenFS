FROM debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad
RUN apt-get update && apt-get install -y --no-install-recommends python3 make clang libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY check.py w4c.py /opt/w4/
WORKDIR /app
