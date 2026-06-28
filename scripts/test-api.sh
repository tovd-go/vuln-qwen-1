#!/bin/bash

set -e

BASE_URL="http://localhost:8080/api/v1"

echo "Testing Vuln Platform API..."
echo ""

# Health check
echo "1. Health Check..."
curl -s $BASE_URL/../health | jq .
echo ""

# Login (using default admin credentials)
echo "2. Login..."
TOKEN=$(curl -s -X POST $BASE_URL/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}' | jq -r '.token')
echo "Token: $TOKEN"
echo ""

# Get dashboard stats
echo "3. Get Dashboard Stats..."
curl -s -X GET $BASE_URL/dashboard/stats \
  -H "Authorization: Bearer $TOKEN" | jq .
echo ""

# List assets
echo "4. List Assets..."
curl -s -X GET $BASE_URL/assets \
  -H "Authorization: Bearer $TOKEN" | jq .
echo ""

# Create asset
echo "5. Create Asset..."
curl -s -X POST $BASE_URL/assets \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"value":"example.com","type":"domain"}' | jq .
echo ""

# List vulnerabilities
echo "6. List Vulnerabilities..."
curl -s -X GET $BASE_URL/vulnerabilities \
  -H "Authorization: Bearer $TOKEN" | jq .
echo ""

# List scan tasks
echo "7. List Scan Tasks..."
curl -s -X GET $BASE_URL/scans \
  -H "Authorization: Bearer $TOKEN" | jq .
echo ""

# Create scan task
echo "8. Create Scan Task..."
TASK_ID=$(curl -s -X POST $BASE_URL/scans \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Test Scan example.com",
    "scan_type": "subdomain",
    "targets": ["example.com"],
    "priority": 5
  }' | jq -r '.id')
echo "Task ID: $TASK_ID"
echo ""

# Wait and check task status
echo "9. Check Task Status..."
sleep 2
curl -s -X GET $BASE_URL/scans/$TASK_ID \
  -H "Authorization: Bearer $TOKEN" | jq .
echo ""

# List workers
echo "10. List Workers..."
curl -s -X GET $BASE_URL/nodes \
  -H "Authorization: Bearer $TOKEN" | jq .
echo ""

# List tools
echo "11. List Tools..."
curl -s -X GET $BASE_URL/tools \
  -H "Authorization: Bearer $TOKEN" | jq .
echo ""

echo "API Testing Complete!"
