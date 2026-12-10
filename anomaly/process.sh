#!/bin/bash
# usage: ./process.sh normal   (or attack)
N=$1; cd ~/projet-sdn
P=anomaly/data/$N.pcap
mkdir -p captures/suricata/$N captures/zeek/$N
sudo suricata -c /etc/suricata/suricata.yaml -r $P -l captures/suricata/$N -k none
(cd captures/zeek/$N && /opt/zeek/bin/zeek -C -r ~/projet-sdn/$P LogAscii::use_json=T)
sudo chown -R $USER:$USER captures
python3 -m backend.services.ids_pipeline --input captures/suricata/$N/eve.json
python3 -m backend.services.zeek_collector --input captures/zeek/$N/conn.log --type conn --output captures/normalized/zeek_conn.jsonl
python3 -m backend.services.zeek_collector --input captures/zeek/$N/http.log --type http --conn-file captures/zeek/$N/conn.log --output captures/normalized/zeek_http.jsonl
python3 -m backend.services.zeek_collector --input captures/zeek/$N/dns.log --type dns --conn-file captures/zeek/$N/conn.log --output captures/normalized/zeek_dns.jsonl
python3 -m backend.services.ids_aggregator
cp captures/normalized/all_events.jsonl anomaly/data/$N.jsonl
wc -l anomaly/data/$N.jsonl
