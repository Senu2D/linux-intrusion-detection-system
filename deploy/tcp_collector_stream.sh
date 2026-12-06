#!/usr/bin/env bash
# Bridge tcpdump to the database writer, dropping the capture capability on the writer side.
set -euo pipefail
export LC_ALL=C

project_dir=/usr/local/lib/networking-ids-tcp
database=/var/lib/networking-ids-tcp/tcp.sqlite3
/usr/bin/tcpdump -p -i lo -nn -tt -l -s 128 \
  'ip and tcp and (tcp[tcpflags] & (tcp-syn|tcp-ack|tcp-fin|tcp-rst) = tcp-syn)' |
  /usr/bin/setpriv --inh-caps=-all --ambient-caps=-all \
    /usr/bin/python3 -B -E -s "$project_dir/tcp_observation_store.py" \
    --db "$database" collect - --interface lo --service-mode
