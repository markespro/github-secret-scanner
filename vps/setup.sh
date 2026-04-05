#!/bin/bash
# Setup script for GitHub Secret Scanner on Ubuntu VPS
set -e

echo "=== Installing system dependencies ==="
sudo apt-get update -qq
sudo apt-get install -y python3 python3-pip git curl nodejs npm

echo "=== Installing TruffleHog ==="
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sudo sh -s -- -b /usr/local/bin
trufflehog --version

echo "=== Installing Python dependencies ==="
pip3 install anthropic requests --break-system-packages

echo "=== Installing PM2 ==="
npm install -g pm2

echo "=== Creating directories ==="
sudo mkdir -p /opt/scanner-api
sudo mkdir -p /opt/cybersec-agent

echo "=== Copying files ==="
cp server.js /opt/scanner-api/server.js
cp ../cybersec_agent.py /opt/cybersec-agent/agent.py

echo ""
echo "=== Setup complete! ==="
echo ""
echo "Next steps:"
echo "1. Copy ecosystem.config.example.js to ecosystem.config.js"
echo "2. Fill in your credentials in ecosystem.config.js"
echo "3. Run: cd /opt/scanner-api && pm2 start ecosystem.config.js"
echo "4. Run: pm2 save && pm2 startup"
echo ""
echo "Test the API:"
echo "  curl http://localhost:3099/scan"
