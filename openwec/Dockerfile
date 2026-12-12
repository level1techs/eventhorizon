# First-party OpenWEC wrapper: the pinned upstream image plus the Event Horizon
# configuration, rendered entrypoint and WEF subscription baked in.
#
# Consumers pull this image instead of bind-mounting the three files from a
# checkout.  entrypoint.sh reads the paths used here: the template from
# /etc/openwec.conf.toml.template, the subscription directory from
# /etc/openwec.d, and the collector-published certificates from /certs.
ARG OPENWEC_IMAGE=ghcr.io/cea-sec/openwec@sha256:8b9733e46f49302cc366533f026945715d9f40f5c257ceaa00368fe096473ab7
FROM ${OPENWEC_IMAGE}

COPY openwec.conf.toml /etc/openwec.conf.toml.template
# COPY --chmod, not RUN chmod: the upstream image runs as uid 1000 (openwec),
# which cannot chmod a root-owned file, and the final image needs no root step.
COPY --chmod=0755 entrypoint.sh /usr/local/bin/openwec-entrypoint.sh
COPY conf/ /etc/openwec.d/

# openwecd loads certificates and the subscription only at startup, so the
# entrypoint waits for the collector's published files before it runs
# `openwec db init` and `openwecd`.  The listener is therefore not open
# immediately on container start; the start period covers that wait.  The
# check reads the listening socket from /proc instead of connecting: a bare
# TCP connect would make OpenWEC log a missing-client-certificate warning on
# every healthcheck.
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 \
    CMD bash -c 'while read -r _ addr _ state _; do [ "$state" = "0A" ] && [ "${addr##*:}" = "1762" ] && exit 0; done < /proc/net/tcp; exit 1'

LABEL org.opencontainers.image.title="Event Horizon WEF collector" \
      org.opencontainers.image.description="Pinned OpenWEC with Event Horizon config baked in" \
      org.opencontainers.image.source="https://github.com/level1techs/eventhorizon" \
      org.opencontainers.image.licenses="GPL-2.0-or-later"

ENTRYPOINT ["/usr/local/bin/openwec-entrypoint.sh"]
