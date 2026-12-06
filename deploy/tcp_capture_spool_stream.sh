#!/usr/bin/env bash
# Keep the capture capability on tcpdump and drop it before the spool writer.
set -euo pipefail
export LC_ALL=C

package=/usr/local/lib/networking-ids-preview
state=/var/lib/networking-ids-tcp-preview
/usr/bin/tcpdump -p -i lo -nn -tt -l -s 128 \
  'ip and tcp and dst host 127.0.0.1 and (tcp[tcpflags] & (tcp-syn|tcp-ack|tcp-fin|tcp-rst) = tcp-syn)' |
  /usr/bin/setpriv --inh-caps=-all --ambient-caps=-all \
    /usr/bin/python3 -B -E -s "$package/tcp_capture_spool.py" "$state/capture.sqlite3" capture --service-mode
