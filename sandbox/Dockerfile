# Isolated static-analysis sandbox. Runs with: no network (analyze), read-only rootfs, tmpfs scratch,
# non-root uid, CPU/mem/pid limits, all caps dropped, single /work mount. See runner in pkgsentry_worker/sandbox.py
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN pip install "guarddog==3.2.0" && guarddog --help > /dev/null
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin sandbox
COPY analyzer /usr/local/lib/python3.11/site-packages/analyzer
WORKDIR /work
USER 10001
ENTRYPOINT ["python", "-I", "-m", "analyzer.main"]
