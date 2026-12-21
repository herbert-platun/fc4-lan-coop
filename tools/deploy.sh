#!/bin/bash
# Upload plugin + config via FTP and verify by reading back.
# Usage: tools/deploy.sh ps4|ps5 <ip[:port]> <online_id>      (default ports: ps4 2121, ps5 2120)
# The online_id must be different on every console (3-16 letters/digits).
cd "$(dirname "$0")/.." || exit 1
usage() { sed -n '2,4s/^# //p' "$0"; exit 2; }
[ $# = 3 ] || usage
case "$1" in ps4) port=2121; dst=data/GoldHEN/plugins/fc4_payload.prx;; ps5) port=2120; dst=data/OnionHEN/sprx/fc4_payload.prx;; *) usage;; esac
[[ "$3" =~ ^[A-Za-z][A-Za-z0-9_-]{2,15}$ ]] || { echo "invalid online_id: $3"; exit 2; }
host=$2; [[ "$host" == *:* ]] || host=$host:$port
url=ftp://$host; prx=${PRX:-payload/build/fc4_payload.prx}
[ -f "$prx" ] || { echo "$prx missing - build it or set PRX=/path/to/fc4_payload.prx"; exit 1; }
t=$(mktemp -d); trap 'rm -r "$t"' EXIT
sed "s/^online_id=.*/online_id=$3/" config/fc4_config.txt > "$t/cfg"
# Upload under a new name, then rename: overwriting in place kept serving the old (cached) code on PS4.
curl -sS --connect-timeout 5 -T "$prx" "$url/$dst.new" || exit 1
curl -s -Q "DELE /$dst" "$url/" -o /dev/null   # may not exist yet
curl -sS -Q "RNFR /$dst.new" -Q "RNTO /$dst" "$url/" -o /dev/null || exit 1
curl -sS -T "$t/cfg" "$url/data/fc4_config.txt" || exit 1
[ "$1" = ps5 ] && curl -sS -Q "SITE CHMOD 777 /$dst" "$url/" -o /dev/null
curl -sS "$url/$dst" -o "$t/prx" && curl -sS "$url/data/fc4_config.txt" -o "$t/cfg2" || exit 1
if cmp -s "$t/cfg" "$t/cfg2" && python3 -I tools/cmp_prx.py "$t/prx" "$prx" "${prx%.prx}.oelf"; then echo "$1: ok ($3)"; else echo "$1: MISMATCH after upload"; exit 1; fi
