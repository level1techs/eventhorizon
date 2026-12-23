FROM python:3.13-slim

ARG VERSION=0.1.16
LABEL org.opencontainers.image.title="Event Horizon collector" \
      org.opencontainers.image.version="${VERSION}"

WORKDIR /app

# Install dependencies
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend code (backend/app/data/ ships with this tree)
COPY backend/app/ ./app/
COPY backend/static/ ./static/

# Container entrypoint and launcher
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY run.sh /usr/local/bin/run.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh /usr/local/bin/run.sh

# Create data directory
RUN mkdir -p /data

# Expose port
EXPOSE 8000

# Health check: the only definition; compose uses it too.  It honours
# WELC_WEB_TLS (the same truthy values the collector accepts) and WELC_PORT,
# and fails on a 503 from /api/v1/health.  The certificate is self-signed by
# design, so verification is disabled for this loopback probe.  During the
# 60 s start period it probes every 2 s (--start-interval, Docker Engine 25+),
# so dependents start as soon as the collector is up while a long first
# migration still has time before failures count.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s --retries=3 \
    CMD python3 -c "import os, ssl, urllib.request; tls = os.environ.get('WELC_WEB_TLS', '').strip().lower() in ('1','true','yes','on','t','y'); port = os.environ.get('WELC_PORT', '8000'); url = ('https' if tls else 'http') + '://127.0.0.1:' + port + '/api/v1/health'; urllib.request.urlopen(url, context=ssl._create_unverified_context() if tls else None, timeout=4)" || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["/usr/local/bin/run.sh"]
