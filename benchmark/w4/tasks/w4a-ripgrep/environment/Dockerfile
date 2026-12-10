FROM debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl ca-certificates gcc libc6-dev xz-utils \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; curl -fsSL https://static.rust-lang.org/dist/rust-1.88.0-x86_64-unknown-linux-gnu.tar.xz -o /tmp/rust.tar.xz; \
    echo "7b5437c1d18a174faae253a18eac22c32288dccfc09ff78d5ee99b7467e21bca  /tmp/rust.tar.xz" | sha256sum -c -; mkdir /tmp/rust; \
    tar -xJf /tmp/rust.tar.xz -C /tmp/rust --strip-components=1; \
    /tmp/rust/install.sh --prefix=/opt/rust --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu >/dev/null; \
    rm -rf /tmp/rust /tmp/rust.tar.xz
ENV PATH=/opt/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN set -eu; mkdir -p /app /tmp/sources; \
    for pair in 4649aa9700619f94cf9c66876e9549d83420e16c:0e815611527b663310e024ea73e0672c8f6a4fa277207037affad1d8905f515c 004370bd1619183b54dbaa41719728edfe892ac6:d0e04ddee0d3006a21f157b5d97b5b45b8c62a004b5d7a089b75c6ee9eabe419 90a680ab45a7eaaffcccb22c4946771d6b424f02:4182614f36eeeff8a40a42fe0cd01a3cd7460b8914d526f2d4058bd160421c43 52115ab633cf04a60a43f2d3727cec729cda5c13:b3cdfba66602072d25f80baff4961bf3d9d618f23b3fccd5f8b51b8f2b41aa4e; do \
      commit=${pair%%:*}; curl -fsSL https://codeload.github.com/BurntSushi/ripgrep/tar.gz/$commit -o /tmp/$commit.tgz; \
      echo "${pair#*:}  /tmp/$commit.tgz" | sha256sum -c -; mkdir /tmp/sources/$commit; \
      tar -xzf /tmp/$commit.tgz -C /tmp/sources/$commit --strip-components=1; done; \
    cp -a /tmp/sources/4649aa9700619f94cf9c66876e9549d83420e16c/. /app/; \
    cargo vendor --versioned-dirs --manifest-path /app/Cargo.toml \
      $(for d in /tmp/sources/*; do printf -- "--sync %s/Cargo.toml " $d; done) /opt/vendor >/dev/null; \
    mkdir /.cargo; printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "/opt/vendor"\n' > /.cargo/config.toml; \
    rm -rf /root/.cargo/registry; \
    rm -rf /tmp/sources /tmp/*.tgz
WORKDIR /app
RUN cargo build --offline >/dev/null 2>&1 && cargo test --offline --no-run -p globset -p ignore -p grep-searcher >/dev/null 2>&1
