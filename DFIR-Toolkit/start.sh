#!/bin/bash
# DFIR Toolkit - Linux Launch Script
cd "$(dirname "$0")"
echo "Starting DFIR Toolkit..."
cd electron && npm start
