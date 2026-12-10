FROM debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl ca-certificates g++ cmake ninja-build git libssl-dev \
    && rm -rf /var/lib/apt/lists/*
ENV CMAKE_BUILD_PARALLEL_LEVEL=8
COPY commit-replay.tar.xz commit-replay.sha256 /tmp/
RUN set -eu; mkdir /opt/commit-replay; \
    python3 -I -c "import sys, tarfile; tarfile.open(sys.argv[1]).extractall(sys.argv[2], filter='data')" \
      /tmp/commit-replay.tar.xz /opt/commit-replay; \
    cd /opt/commit-replay; sha256sum --strict --quiet -c /tmp/commit-replay.sha256; \
    test "$(find . -type f | wc -l)" = "$(wc -l < /tmp/commit-replay.sha256)"; \
    chmod -R a-w /opt/commit-replay; rm /tmp/commit-replay.tar.xz /tmp/commit-replay.sha256; \
    test "$(command -v git)" = /usr/bin/git; test -z "$(ldd /usr/bin/git | grep -e 'not found' -e /app/)"
RUN set -eu; mkdir /app; curl -fsSL https://codeload.github.com/pocoproject/poco/tar.gz/a74871684ffd73b6b504439cb149efe1a50e22f8 -o /tmp/a74871684ffd73b6b504439cb149efe1a50e22f8.tgz; \
    echo "cdeaabe3edea5cd34df276823432c257f97d19cb154bdb7116ec22e6cce9b3e4  /tmp/a74871684ffd73b6b504439cb149efe1a50e22f8.tgz" | sha256sum -c -; tar -xzf /tmp/a74871684ffd73b6b504439cb149efe1a50e22f8.tgz -C /app --strip-components=1; rm /tmp/a74871684ffd73b6b504439cb149efe1a50e22f8.tgz; \
    python3 /opt/commit-replay/apply_commit.py verify --root /app --step /opt/commit-replay/steps/001.json --state before
WORKDIR /app
RUN cmake -S /app -B /app/cmake-build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DENABLE_TESTS=ON -DENABLE_DATA_MYSQL=OFF -DENABLE_DATA_POSTGRESQL=OFF -DENABLE_DATA_ODBC=OFF -DENABLE_APACHECONNECTOR=OFF >/dev/null && cmake --build cmake-build --target ActiveRecord CodeGeneration CppParser Crypto Data DataSQLite Encodings Foundation Geo JSON JWT MongoDB Net NetSSL Prometheus Redis RemotingNG RemotingNGHTTP RemotingNGJSONRPC RemotingNGREST RemotingNGSOAP RemotingNGTCP Serial Util XML XSDParser XSDTypes Zip >/dev/null
