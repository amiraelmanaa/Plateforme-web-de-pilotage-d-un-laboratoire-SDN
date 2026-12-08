#!/bin/bash
hx() { local h=$1; shift; sudo mnexec -a "$(pgrep -f "^bash --norc --noediting -is mininet:$h$")" "$@"; }
OUT=~/projet-sdn/anomaly/data
sudo -v
hx h1 python3 -m http.server 8000 --bind 10.0.2.20 --directory /tmp >/dev/null 2>&1 &
sleep 2

echo "== NORMAL TRAFFIC (5 min) =="
sudo tcpdump -i s1-eth4 -nn -s0 -U -w $OUT/normal.pcap >/dev/null 2>&1 &
hx h8 timeout 300 bash -c 'while true; do curl -s -o /dev/null http://10.0.2.20:8000; sleep 1; done' &
hx h9 timeout 300 bash -c 'while true; do curl -s -o /dev/null http://10.0.2.20:8000; sleep 2; done' &
sleep 305
sudo pkill -INT tcpdump; sleep 2

echo "== ATTACKS (about 1 min) =="
sudo tcpdump -i s1-eth4 -nn -s0 -U -w $OUT/attack.pcap >/dev/null 2>&1 &
hx h8 timeout 90 bash -c 'while true; do curl -s -o /dev/null http://10.0.2.20:8000; sleep 1; done' &
sleep 10
echo "scan_start $(date +%s)" > $OUT/labels.txt
hx h3 nmap -sS -p 1-1000 10.0.2.20 > $OUT/nmap.txt
echo "scan_end $(date +%s)" >> $OUT/labels.txt
sleep 10
echo "flood_start $(date +%s)" >> $OUT/labels.txt
hx h3 timeout 10 hping3 -S --flood -p 8000 10.0.2.20 >/dev/null 2>&1
echo "flood_end $(date +%s)" >> $OUT/labels.txt
sleep 10
sudo pkill -INT tcpdump
echo "DONE"; ls -lh $OUT
