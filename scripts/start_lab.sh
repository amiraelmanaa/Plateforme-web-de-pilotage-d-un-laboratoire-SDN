
#!/bin/bash

set -e

PROJECT_DIR="/home/amira/projet-sdn"
CONTROLLER_DIR="$PROJECT_DIR/controller"

echo "Demarrage du controleur OS-Ken..."

cd "$CONTROLLER_DIR"

source venv/bin/activate

osken-manager simple_switch_13.py \
    > /tmp/sdn_controller.log 2>&1 &

echo $! > /tmp/sdn_controller.pid

echo "Attente du port OpenFlow 6653..."

READY=0

for i in $(seq 1 15); do
    if ss -ltn | grep -q ':6653'; then
        READY=1
        break
    fi
    sleep 1
done

if [ "$READY" -ne 1 ]; then
    echo "ERREUR : le controleur ne demarre pas."
    cat /tmp/sdn_controller.log
    exit 1
fi

echo "Controleur pret."

echo "Demarrage de Mininet..."

cd "$PROJECT_DIR"

python3 topology/topology.py \
    > /tmp/sdn_topology.log 2>&1 &

echo $! > /tmp/sdn_topology.pid

sleep 3

if ! kill -0 "$(cat /tmp/sdn_topology.pid)" 2>/dev/null; then
    echo "ERREUR : Mininet n'a pas demarre."
    cat /tmp/sdn_topology.log
    exit 1
fi

echo "Laboratoire SDN demarre."

