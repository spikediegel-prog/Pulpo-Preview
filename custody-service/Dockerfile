FROM python:3.11.18-slim-trixie@sha256:61e01f72680f86a5279ad510818ab7b2ee9f049822589d4e34e33e044360356c

# glibc 2.41-12+deb13u6 (DSA-6693-1) fixes CVE-2026-136270; the pinned
# base digest and the current python:3.11.18-slim-trixie tag both still
# ship deb13u5, so upgrade the two glibc packages explicitly from
# trixie-security. Exact version pins keep the change bounded.
# shadow-utils 1:4.17.5-0+deb13u1 fixes CVE-2026-150246 (--prefix
# argument confusion in the account utilities); the pinned base ships
# 1:4.17.4-2, so upgrade passwd and login.defs explicitly the same way.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
      libc6=2.41-12+deb13u6 \
      libc-bin=2.41-12+deb13u6 \
      passwd=1:4.17.5-0+deb13u1 \
      login.defs=1:4.17.5-0+deb13u1 \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/opt/pulpo

RUN groupadd --system pulpo && useradd --system --gid pulpo --home-dir /nonexistent --shell /usr/sbin/nologin pulpo

WORKDIR /opt/pulpo

COPY pulpo ./pulpo
COPY custody-service ./custody-service

RUN python -m pip install --no-cache-dir --upgrade 'pip==26.2.2' 'setuptools==84.2.1' 'wheel==0.48.0' \
    && python -m pip install --no-cache-dir 'cryptography==50.0.2' './custody-service' \
    && mkdir -p /var/lib/pulpo \
    && python -m pip check \
    && chown -R pulpo:pulpo /var/lib/pulpo /opt/pulpo

# Service images do not need terminal inspection tools or SUID/SGID helpers.
RUN find / -xdev -type f -perm /6000 -exec chmod a-s -- {} + \
    && rm -f -- /usr/bin/infocmp
USER pulpo

EXPOSE 8080
VOLUME ["/var/lib/pulpo"]

HEALTHCHECK --interval=5s --timeout=2s --start-period=5s --retries=6 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=1).read()" || exit 1

CMD ["uvicorn", "pulpo_custody_service.main:app", "--app-dir", "custody-service/src", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--no-access-log"]
