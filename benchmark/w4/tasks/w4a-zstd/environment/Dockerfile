FROM debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl ca-certificates make clang libc6-dev \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; mkdir -p /app /tmp/sources; \
    for pair in f8745da6ff1ad1e7bab384bd1f9d742439278e99:4b0bd1f0cfb25e61b9103c35f27395530ff5b4c0d2513a00fd745849e85ea52c; do \
      commit=${pair%%:*}; curl -fsSL https://codeload.github.com/facebook/zstd/tar.gz/$commit -o /tmp/$commit.tgz; \
      echo "${pair#*:}  /tmp/$commit.tgz" | sha256sum -c -; mkdir /tmp/sources/$commit; \
      tar -xzf /tmp/$commit.tgz -C /tmp/sources/$commit --strip-components=1; done; \
    cp -a /tmp/sources/f8745da6ff1ad1e7bab384bd1f9d742439278e99/. /app/; \
    rm -rf /tmp/sources /tmp/*.tgz
WORKDIR /app
RUN make -j8 CC=clang zstd >/dev/null && make -j8 -C tests CC=clang fuzzer zstreamtest >/dev/null
