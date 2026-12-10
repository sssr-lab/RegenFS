FROM debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl ca-certificates g++ cmake ninja-build \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; mkdir -p /app /tmp/sources; \
    for pair in 407c905e45ad75fc29bf0f9bb7c5c2fd3475976f:2bc1fe4a5b6d5d6a614239b4ca1d520e66e152a02d3d262684d26dfd6ab3438a; do \
      commit=${pair%%:*}; curl -fsSL https://codeload.github.com/fmtlib/fmt/tar.gz/$commit -o /tmp/$commit.tgz; \
      echo "${pair#*:}  /tmp/$commit.tgz" | sha256sum -c -; mkdir /tmp/sources/$commit; \
      tar -xzf /tmp/$commit.tgz -C /tmp/sources/$commit --strip-components=1; done; \
    cp -a /tmp/sources/407c905e45ad75fc29bf0f9bb7c5c2fd3475976f/. /app/; \
    rm -rf /tmp/sources /tmp/*.tgz; cmake -S /app -B /app/build -G Ninja >/dev/null
WORKDIR /app
RUN ninja -C build >/dev/null
