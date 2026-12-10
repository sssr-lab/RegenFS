FROM debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl ca-certificates gcc libc6-dev xz-utils \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    curl -fsSL https://static.rust-lang.org/dist/rust-1.88.0-x86_64-unknown-linux-gnu.tar.xz -o /tmp/rust.tar.xz; \
    echo "7b5437c1d18a174faae253a18eac22c32288dccfc09ff78d5ee99b7467e21bca  /tmp/rust.tar.xz" | sha256sum -c -; mkdir /tmp/rust; \
    tar -xJf /tmp/rust.tar.xz -C /tmp/rust --strip-components=1; \
    /tmp/rust/install.sh --prefix=/opt/rust --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu >/dev/null; \
    rm -rf /tmp/rust /tmp/rust.tar.xz
ENV PATH=/opt/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
COPY check.py w4c.py /opt/w4/
WORKDIR /app
