# SPDX-License-Identifier: MIT
FROM python:3.12-slim-bookworm AS py312

COPY wheels /tmp/wheels
RUN python3.12 -m pip install --no-cache-dir --no-index \
    --find-links=/tmp/wheels pytest==8.3.4 ruff==0.8.4 && \
    rm -rf /tmp/wheels && \
    find /usr/local/lib/python3.12 -type d -name "__pycache__" -exec rm -rf {} + && \
    mkdir -p /opt/py312/bin /opt/py312/lib /opt/py312/include && \
    cp -a /usr/local/bin/python3.12 /usr/local/bin/pytest /usr/local/bin/ruff /opt/py312/bin/ && \
    sed -i '1s|#!/usr/local/bin/python.*|#!/opt/py312/bin/python3.12|' /opt/py312/bin/pytest && \
    cp -a /usr/local/lib/libpython3.12.so* /usr/local/lib/libpython3.so /usr/local/lib/python3.12 /opt/py312/lib/ && \
    cp -a /usr/local/include/python3.12 /opt/py312/include/

FROM gcc:14-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    ECC_WORKSPACE=/workspace/ecc_core

# gcc:14-bookworm already ships gcc, make, git, patch, diffutils; add only clang-format and clang-tidy.
RUN apt-get update && apt-get install -y --no-install-recommends \
    clang-format \
    clang-tidy \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /usr/share/doc/* /usr/share/man/*

COPY --from=py312 /opt/py312 /opt/py312

RUN echo "/opt/py312/lib" > /etc/ld.so.conf.d/py312.conf && \
    ldconfig && \
    ln -sf /opt/py312/bin/python3.12 /usr/local/bin/python3.12 && \
    ln -sf /opt/py312/bin/python3.12 /usr/local/bin/python3 && \
    ln -sf /opt/py312/bin/python3.12 /usr/local/bin/python && \
    ln -sf /opt/py312/bin/pytest /usr/local/bin/pytest && \
    ln -sf /opt/py312/bin/ruff /usr/local/bin/ruff

WORKDIR /workspace/ecc_core
COPY environment/ecc_core /workspace/ecc_core

RUN git init -q && \
    git config user.name "CairnBuild" && \
    git config user.email "cairnbuild@users.noreply.local" && \
    git add -A && \
    git commit -q -m "baseline: ecc_core initial state" && \
    make clean && make -j2 smoke && make clean

CMD ["/bin/bash"]
