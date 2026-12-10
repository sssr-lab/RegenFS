FROM debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad
RUN apt-get update && apt-get install -y --no-install-recommends python3 make gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY w4m-io.c w4m.mk w4m.py /opt/w4/
RUN gcc -O2 -o /opt/w4/w4m-io /opt/w4/w4m-io.c \
    && gcc -O2 -shared -fPIC -DW4M_MAKE_PLUGIN -o /opt/w4/w4m.so /opt/w4/w4m-io.c \
    && test "$(cd /tmp && make -s -f /opt/w4/w4m.mk W4M=selftest)" = '{"ok":true}'
WORKDIR /app
