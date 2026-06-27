#!/bin/bash
# run.sh
# Script chay toan bo kich ban mo phong tan cong DoS (beacon flooding) trong VANET:
#   1. Kich hoat moi truong Python (venv co traci/matplotlib/numpy/pandas)
#   2. Sinh map.net.xml tu map.nod.xml + map.edg.xml bang netconvert
#   3. Chay simulation.py (SUMO-GUI + trust engine, ghi log results.csv)
#   4. Chay visualizer.py de ve bieu do ket qua

set -e

export SUMO_HOME=/usr/share/sumo
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo ">>> [1/4] Kich hoat virtualenv ~/vanet_env ..."
source ~/vanet_env/bin/activate

echo ">>> [2/4] Sinh map.net.xml bang netconvert ..."
netconvert \
    --node-files="$SCRIPT_DIR/map/map.nod.xml" \
    --edge-files="$SCRIPT_DIR/map/map.edg.xml" \
    --output-file="$SCRIPT_DIR/map/map.net.xml"

echo ">>> [3/4] Chay mo phong TraCI (DoS attack) ..."
python3 "$SCRIPT_DIR/simulation.py"

echo ">>> [4/4] Ve bieu do ket qua ..."
python3 "$SCRIPT_DIR/visualizer.py"

echo ">>> Hoan tat. Xem ket qua tai:"
echo "      - $SCRIPT_DIR/results.csv"
echo "      - $SCRIPT_DIR/dos_attack_charts.png"
