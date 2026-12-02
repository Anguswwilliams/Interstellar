FROM debian:bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends tor snowflake-client gosu curl ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && mkdir -p /var/lib/tor \
  && chown debian-tor:debian-tor /var/lib/tor

COPY entrypoint.sh /usr/local/bin/tor-entrypoint
RUN chmod 755 /usr/local/bin/tor-entrypoint

ENTRYPOINT ["/usr/local/bin/tor-entrypoint"]
