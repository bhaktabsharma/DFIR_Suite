#!/bin/bash
# DFIR Toolkit - Linux Installation Script
set -e

CYAN='\033[0;36m'; GREEN='\033[0;32m'; WARN='\033[0;33m'; RED='\033[0;31m'; NC='\033[0m'
echo -e "\n${CYAN}╔══════════════════════════════════════════════╗"
echo -e "  DFIR Toolkit v1.0.0 — Linux Installation"
echo -e "╚══════════════════════════════════════════════╝${NC}\n"

# Detect Python
echo -e "[1/4] Checking Python..."
if command -v python3 &>/dev/null; then
    PY=$(command -v python3)
    VER=$($PY --version 2>&1)
    echo -e "  ${GREEN}✓${NC} Found: $VER"
else
    echo -e "  ${RED}✗ Python 3 not found.${NC}"
    echo "  Install with: sudo apt install python3 python3-pip  (Ubuntu/Debian)"
    echo "             or: sudo dnf install python3              (Fedora)"
    exit 1
fi

# Detect Node.js
echo -e "\n[2/4] Checking Node.js..."
if command -v node &>/dev/null; then
    echo -e "  ${GREEN}✓${NC} Found: $(node --version)"
else
    echo -e "  ${RED}✗ Node.js not found.${NC}"
    echo "  Install with: curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -"
    echo "             then: sudo apt install nodejs"
    exit 1
fi

# Install Python packages
echo -e "\n[3/4] Installing Python backend packages..."
cd "$(dirname "$0")"
$PY -m pip install -r backend/requirements.txt --quiet
echo -e "  ${GREEN}✓${NC} Python packages installed."

# Install Electron packages
echo -e "\n[4/4] Installing Electron frontend packages..."
cd electron && npm install --quiet && cd ..
echo -e "  ${GREEN}✓${NC} Electron packages installed."

# Create runtime directories
mkdir -p evidence reports logs temp
echo -e "  ${GREEN}✓${NC} Runtime directories created."

echo -e "\n${GREEN}╔══════════════════════════════════════════════╗"
echo -e "  Installation complete!"
echo -e "  Run: ./start.sh"
echo -e "╚══════════════════════════════════════════════╝${NC}\n"
