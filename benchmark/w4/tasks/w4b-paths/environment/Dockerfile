FROM debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl ca-certificates fio make gcc libc6-dev zlib1g-dev perl gcc libc6-dev xz-utils \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; curl -fsSL https://static.rust-lang.org/dist/rust-1.88.0-x86_64-unknown-linux-gnu.tar.xz -o /tmp/rust.tar.xz; \
    echo "7b5437c1d18a174faae253a18eac22c32288dccfc09ff78d5ee99b7467e21bca  /tmp/rust.tar.xz" | sha256sum -c -; mkdir /tmp/rust; \
    tar -xJf /tmp/rust.tar.xz -C /tmp/rust --strip-components=1; \
    /tmp/rust/install.sh --prefix=/opt/rust --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu >/dev/null; \
    rm -rf /tmp/rust /tmp/rust.tar.xz
ENV PATH=/opt/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN set -eu; \
    curl -fsSL https://codeload.github.com/git/git/tar.gz/683c54c999c301c2cd6f715c411407c413b1d84e -o /tmp/683c54c999c301c2cd6f715c411407c413b1d84e.tgz; echo "863d0b8a22d46ac58dba8e061d0426bae380493d8d0a386f889a3e8a379f9f8f  /tmp/683c54c999c301c2cd6f715c411407c413b1d84e.tgz" | sha256sum -c -; \
    mkdir -p /app/git; tar -xzf /tmp/683c54c999c301c2cd6f715c411407c413b1d84e.tgz -C /app/git --strip-components=1; rm /tmp/683c54c999c301c2cd6f715c411407c413b1d84e.tgz; \
    curl -fsSL https://codeload.github.com/BurntSushi/ripgrep/tar.gz/4649aa9700619f94cf9c66876e9549d83420e16c -o /tmp/4649aa9700619f94cf9c66876e9549d83420e16c.tgz; echo "0e815611527b663310e024ea73e0672c8f6a4fa277207037affad1d8905f515c  /tmp/4649aa9700619f94cf9c66876e9549d83420e16c.tgz" | sha256sum -c -; \
    mkdir -p /app/ripgrep; tar -xzf /tmp/4649aa9700619f94cf9c66876e9549d83420e16c.tgz -C /app/ripgrep --strip-components=1; rm /tmp/4649aa9700619f94cf9c66876e9549d83420e16c.tgz; \
    printf 'NO_CURL=1\nNO_EXPAT=1\nNO_GETTEXT=1\nNO_TCLTK=1\nNO_PYTHON=1\nNO_OPENSSL=1\n' > /app/git/config.mak; \
    cargo vendor --versioned-dirs --manifest-path /app/ripgrep/Cargo.toml /opt/vendor >/dev/null; \
    mkdir /.cargo; printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "/opt/vendor"\n' > /.cargo/config.toml; \
    rm -rf /root/.cargo/registry
RUN cd /app/git && make -j8 all >/dev/null && ./git init -q && ./git add -A && ./git -c user.name=W4 -c user.email=w4@agentsfs.invalid commit -q -m 'W4b start'
RUN cd /app/ripgrep && cargo build --offline >/dev/null 2>&1 && cargo test --offline --no-run -p globset -p ignore -p grep-searcher >/dev/null 2>&1
COPY w4b.py /opt/w4/
WORKDIR /app
