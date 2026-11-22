
#!/bin/bash

echo "Arret du laboratoire SDN..."

if [ -f /tmp/sdn_topology.pid ]; then
    kill -INT "$(cat /tmp/sdn_topology.pid)" 2>/dev/null || true
    rm -f /tmp/sdn_topology.pid
fi

sleep 2

if [ -f /tmp/sdn_controller.pid ]; then
    kill -TERM "$(cat /tmp/sdn_controller.pid)" 2>/dev/null || true
    rm -f /tmp/sdn_controller.pid
fi

echo "Nettoyage Mininet..."

mn -c

echo "Laboratoire arrete."
