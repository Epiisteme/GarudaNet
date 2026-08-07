#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
export GARUDANET_API_ADDR="${GARUDANET_API_ADDR:-127.0.0.1:8080}"
export GARUDANET_WEB_DIR="${GARUDANET_WEB_DIR:-frontend/dist}"
exec cargo run -p garudanet --bin garudanet-api
