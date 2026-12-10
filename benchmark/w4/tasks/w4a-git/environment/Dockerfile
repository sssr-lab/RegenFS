FROM debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl ca-certificates make gcc libc6-dev zlib1g-dev perl \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; mkdir -p /app /tmp/sources; \
    for pair in 683c54c999c301c2cd6f715c411407c413b1d84e:863d0b8a22d46ac58dba8e061d0426bae380493d8d0a386f889a3e8a379f9f8f; do \
      commit=${pair%%:*}; curl -fsSL https://codeload.github.com/git/git/tar.gz/$commit -o /tmp/$commit.tgz; \
      echo "${pair#*:}  /tmp/$commit.tgz" | sha256sum -c -; mkdir /tmp/sources/$commit; \
      tar -xzf /tmp/$commit.tgz -C /tmp/sources/$commit --strip-components=1; done; \
    cp -a /tmp/sources/683c54c999c301c2cd6f715c411407c413b1d84e/. /app/; \
    rm -rf /tmp/sources /tmp/*.tgz; printf 'NO_CURL=1\nNO_EXPAT=1\nNO_GETTEXT=1\nNO_TCLTK=1\nNO_PYTHON=1\nNO_OPENSSL=1\n' > /app/config.mak
WORKDIR /app
RUN make -j8 all >/dev/null
