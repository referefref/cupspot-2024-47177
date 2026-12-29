#!/bin/bash
# Installs CUPS, the build tools for pycups and CUPSpot on Debian or Ubuntu.
# Without --no-install-recommends, cups also brings cups-browsed and Avahi, which add the real
# printers of your network to the decoy and announce the decoy to them.
set -e
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"

$SUDO apt-get update
$SUDO apt-get install -y --no-install-recommends git cups libcups2-dev python3-dev python3-venv gcc
git clone https://github.com/referefref/cupspot-2024-47177.git
cd cupspot-2024-47177
python3 -m venv venv
venv/bin/pip install -r requirements.txt
$SUDO systemctl enable --now cups
echo "Start with: cd cupspot-2024-47177 && venv/bin/python cupspot.py 0.0.0.0   (as root or a member of lpadmin)"
