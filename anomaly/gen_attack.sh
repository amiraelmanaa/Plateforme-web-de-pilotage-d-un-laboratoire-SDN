#!/bin/bash
hx() { local h=$1; shift; sudo mnexec -a "$(pgrep -f "^bash --norc --noediting -is mininet:$h$")" "$@"; }
OUT=~/projet-sdn/anomaly/data
sudo -v
pgrep -f "http.server 8000" >/dev/null || { hx h1 python3 -m http.server 8000 --bind 10.0.2.20 --directory /tmp >/dev/null 2>&1 & sleep 2; }

cat > /tmp/scan.py <<'PY'
import socket
for p in range(1,1001):
    s=socket.socket(); s.settimeout(0.05)
    try: s.connect(("10.0.2.20",p))
    except Exception: pass
    s.close()
PY
cat > /tmp/flood.py <<'PY'
import socket,time
t=time.time()+10
while time.time()<t:
    s=socket.socket(); s.settimeout(0.01)
    try: s.connect(("10.0.2.20",8000))
    except Exception: pass
    s.close()
PY

sudo tcpdump -i s1-eth4 -nn -s0 -U -w $OUT/attack.pcap >/dev/null 2>&1 &
hx h8 timeout 80 bash -c 'while true; do curl -s -o /dev/null http://10.0.2.20:8000; sleep 1; done' &
sleep 10
echo "scan_start $(date +%s)" > $OUT/labels.txt
if command -v nmap >/dev/null; then hx h3 nmap -sS -p 1-1000 10.0.2.20 > $OUT/nmap.txt; else hx h3 python3 /tmp/scan.py; fi
echo "scan_end $(date +%s)" >> $OUT/labels.txt
sleep 10
echo "flood_start $(date +%s)" >> $OUT/labels.txt
if command -v hping3 >/dev/null; then hx h3 timeout 10 hping3 -S --flood -p 8000 10.0.2.20 >/dev/null 2>&1; else hx h3 python3 /tmp/flood.py; fi
echo "flood_end $(date +%s)" >> $OUT/labels.txt
sleep 10
sudo pkill -INT tcpdump; sleep 2
cat $OUT/labels.txt; ls -lh $OUT
