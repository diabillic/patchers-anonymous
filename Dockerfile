# Build: docker build --pull --build-arg PATCHED_AT=$(date +%s) --build-arg REVISION=$(git rev-parse HEAD) -t patchers-anonymous .
# Run:   docker run -d --name patchers-anonymous --restart unless-stopped \
#     --env-file agent.env \
#     -v patchers-anonymous-data:/var/lib/patchers-anonymous \
#     -p 8765:8765 \
#     patchers-anonymous
#
# agent.env holds the settings in .env.example (the deploy workflow renders it from repo variables and secrets).

FROM python:3.13-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
ENV TZ=America/New_York

ARG DEBIAN_FRONTEND=noninteractive
ARG PATCHED_AT=unknown
RUN echo "Patching the base OS ($PATCHED_AT)" \
 && apt-get update \
 && apt-get -y full-upgrade \
 && apt-get install -y --no-install-recommends ca-certificates openssh-client sshpass tzdata \
 && ln -snf "/usr/share/zoneinfo/$TZ" /etc/localtime && echo "$TZ" > /etc/timezone \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

RUN groupadd --system patchers-anonymous \
 && useradd --system --gid patchers-anonymous --home-dir /var/lib/patchers-anonymous --shell /usr/sbin/nologin patchers-anonymous \
 && install -d -o patchers-anonymous -g patchers-anonymous /var/lib/patchers-anonymous

WORKDIR /opt/patchers-anonymous/app
COPY requirements.txt ./
RUN pip install -r requirements.txt
COPY patchers_anonymous/ ./patchers_anonymous/
ARG REVISION=unknown
RUN echo "$REVISION" > REVISION

ENV STATE_PATH=/var/lib/patchers-anonymous/state.json
USER patchers-anonymous
VOLUME ["/var/lib/patchers-anonymous"]
EXPOSE 8765
HEALTHCHECK --interval=60s --timeout=15s --start-period=2m --retries=5 \
  CMD ["python", "-m", "patchers_anonymous.health"]
CMD ["python", "-m", "patchers_anonymous"]
