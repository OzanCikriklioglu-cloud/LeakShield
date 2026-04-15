#!/usr/bin/env bash
set -euo pipefail

LEAKSHIELD="http://localhost:8080"
BACKEND_DIRECT="http://localhost:9090"

AUTH_HEADER=$(curl -s "$LEAKSHIELD/demo/auth/token?role=ADMIN" | sed -n 's/.*"authorizationHeader":"\([^"]*\)".*/\1/p')

if [[ -z "$AUTH_HEADER" ]]; then
  echo "Failed to obtain demo JWT from $LEAKSHIELD/demo/auth/token?role=ADMIN"
  exit 1
fi

echo ""
echo "========================================================"
echo "        LeakShield Demo - Runtime Leak Detection"
echo "========================================================"
echo ""

echo "Registering leaky-backend as a proxy endpoint..."
curl -s -X POST "$LEAKSHIELD/api/endpoints" \
  -H "Content-Type: application/json" \
  -H "Authorization: $AUTH_HEADER" \
  -d '{"name":"leaky-backend","targetUrl":"http://leaky-backend:9090","pathPrefix":"/leaky","rateLimit":100,"redactionEnabled":true}' || true

echo ""
echo "--------------------------------------------------------"
echo "TEST 1: Debug endpoint leaks AWS keys + DB password"
echo "--------------------------------------------------------"
echo "Direct (secrets visible):"
curl -s "$BACKEND_DIRECT/debug/env"
echo ""
echo "Via LeakShield (JWT protected path):"
curl -s "$LEAKSHIELD/proxy/leaky/debug/env" \
  -H "Authorization: $AUTH_HEADER"
echo ""

echo "--------------------------------------------------------"
echo "TEST 2: Error response leaks connection string"
echo "--------------------------------------------------------"
echo "Direct:"
curl -s "$BACKEND_DIRECT/api/data?fail=true"
echo ""
echo "Via LeakShield:"
curl -s "$LEAKSHIELD/proxy/leaky/api/data?fail=true" \
  -H "Authorization: $AUTH_HEADER"
echo ""

echo "--------------------------------------------------------"
echo "TEST 3: PII (credit card + SSN)"
echo "--------------------------------------------------------"
echo "Direct:"
curl -s "$BACKEND_DIRECT/api/users/1"
echo ""
echo "Via LeakShield:"
curl -s "$LEAKSHIELD/proxy/leaky/api/users/1" \
  -H "Authorization: $AUTH_HEADER"
echo ""

echo "--------------------------------------------------------"
echo "TEST 4: Clean response passes through unchanged"
echo "--------------------------------------------------------"
curl -s "$LEAKSHIELD/proxy/leaky/api/health" \
  -H "Authorization: $AUTH_HEADER"
echo ""

echo "--------------------------------------------------------"
echo "Incident Log (last 5 detected leaks)"
echo "--------------------------------------------------------"
curl -s "$LEAKSHIELD/api/incidents?size=5" \
  -H "Authorization: $AUTH_HEADER"
echo ""
echo "Demo complete. RabbitMQ UI: http://localhost:15672"
