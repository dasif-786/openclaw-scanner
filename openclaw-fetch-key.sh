#!/bin/bash
#
# OpenClaw exec secret provider bridge script.
#
# OpenClaw pipes a JSON request on stdin:
#   { "protocolVersion": 1, "provider": "cloudways-db", "ids": ["customer-acme"] }
#
# This script calls the Flask API /keys/fetch to get the SSH private key
# from the MW Database and returns it in the exec provider protocol format.
#
# Install: copy to /usr/local/bin/openclaw-fetch-key and chmod +x
#
# Required env vars:
#   SCANNER_API_URL   — Flask scanner API base URL (e.g. http://localhost:5000)
#   SCANNER_API_TOKEN — Bearer token for the API (optional if API has no auth)

set -euo pipefail

SCANNER_API_URL="${SCANNER_API_URL:-http://localhost:5000}"
SCANNER_API_TOKEN="${SCANNER_API_TOKEN:-}"

# Read the JSON request from stdin (sent by OpenClaw)
REQUEST=$(cat)

# Extract the first ID from the request — this is the customer_id
CUSTOMER_ID=$(echo "$REQUEST" | jq -r '.ids[0] // empty')

if [ -z "$CUSTOMER_ID" ]; then
  echo '{"error": "No customer ID provided"}' >&2
  exit 1
fi

# Build auth header
AUTH_HEADER=""
if [ -n "$SCANNER_API_TOKEN" ]; then
  AUTH_HEADER="Authorization: Bearer $SCANNER_API_TOKEN"
fi

# Call the Flask API to get the SSH key from the MW Database
RESPONSE=$(curl -s -f \
  -X POST \
  -H "Content-Type: application/json" \
  ${AUTH_HEADER:+-H "$AUTH_HEADER"} \
  -d "{\"customer_id\": \"$CUSTOMER_ID\"}" \
  "$SCANNER_API_URL/keys/fetch" 2>/dev/null) || {
  echo "Failed to fetch key for customer: $CUSTOMER_ID" >&2
  exit 1
}

# Extract the SSH private key from the response
SSH_KEY=$(echo "$RESPONSE" | jq -r '.ssh_private_key // empty')

if [ -z "$SSH_KEY" ]; then
  ERROR=$(echo "$RESPONSE" | jq -r '.error // "Unknown error"')
  echo "Key fetch failed for customer $CUSTOMER_ID: $ERROR" >&2
  exit 1
fi

# Return in OpenClaw exec secret provider protocol format
jq -n --arg id "$CUSTOMER_ID" --arg key "$SSH_KEY" \
  '{ protocolVersion: 1, values: { ($id): $key } }'
