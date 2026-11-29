#!/bin/bash

# Check for exposed services and risky configurations
# This script is read-only and does not make changes

echo "Checking for potential Radware Cloud WAF management API exposure..."

# Check if any services are listening on public interfaces
echo "1. Checking for services listening on public interfaces:"
netstat -tuln | grep -E ':(80|443|8080|8443)' | grep -v '127.0.0.1'

# Check if any services are listening on all interfaces
echo "2. Checking for services listening on all interfaces:"
netstat -tuln | grep -E ':(80|443|8080|8443)' | grep '0.0.0.0:'

# Check for common internal service ports that might be exposed
echo "3. Checking for common internal service ports:"
netstat -tuln | grep -E ':([1-9][0-9]{2,4})' | grep -v '127.0.0.1'

# Check for firewall rules that allow public access to internal services
echo "4. Checking iptables rules (if available):"
if command -v iptables &> /dev/null; then
    iptables -L -n -v 2>/dev/null | grep -E 'ACCEPT.*((80|443|8080|8443)|[1-9][0-9]{2,4})'
fi

echo "Check complete. Review the output above for potential exposure risks."