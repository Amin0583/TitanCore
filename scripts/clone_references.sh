#!/usr/bin/env bash
set -euo pipefail

mkdir -p references
cd references

if [ ! -d "openvpn" ]; then
  echo "Cloning MahanAmini/openvpn (GassLight reference)..."
  git clone --depth 1 https://github.com/MahanAmini/openvpn.git openvpn
else
  echo "references/openvpn already exists."
fi

echo "Done. Remember: everything inside references/ is strictly READ-ONLY."
