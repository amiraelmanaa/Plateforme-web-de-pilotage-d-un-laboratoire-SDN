#!/bin/bash

set -e

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTROLLER_DIR="$PROJECT_DIR/controller"

echo "Projet : $PROJECT_DIR"
echo "Demarrage du controleur OS-Ken..."

cd "$CONTROLLER_DIR"
source venv/bin/activate

osken-manager simple_switch_13.py response_executor.py \
    > /tmp/sdn_controller.log 2>&1 &

echo $! > /tmp/sdn_controller.pid

echo "Controleur lance."
echo "Pour la topologie, utiliser le dashboard."
