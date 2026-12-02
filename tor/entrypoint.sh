#!/bin/sh
set -eu

torrc=$(mktemp)
chmod 644 "$torrc"
cat > "$torrc" <<'EOF'
ClientOnly 1
DataDirectory /var/lib/tor
SocksPort 0.0.0.0:9050
DNSPort 0.0.0.0:9053
UseBridges 1
ClientTransportPlugin snowflake exec /usr/bin/snowflake-client -url https://snowflake-broker.torproject.net/ -ampcache https://cdn.ampproject.org/ -front www.google.com -ice stun:stun.l.google.com:19302,stun:stun.voip.blackberry.com:3478,stun:stun.altar.com.pl:3478
Bridge snowflake 192.0.2.3:1 2B280B23E1107BB62ABFC40DDCC8824814F80A72
Log notice stdout
EOF

exec gosu debian-tor tor -f "$torrc"
