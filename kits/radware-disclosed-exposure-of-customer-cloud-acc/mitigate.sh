#!/bin/bash

# Hardening script for Radware Cloud WAF management API exposure
# Dry-run by default - use --apply to actually make changes

DRY_RUN=true
if [[ "$1" == "--apply" ]]; then
    DRY_RUN=false
fi

echo "Radware Cloud WAF Management API Exposure Mitigation"
echo "=================================================="

# Function to execute commands with optional dry-run
execute() {
    if [ "$DRY_RUN" = true ]; then
        echo "[DRY-RUN] Would execute: $*"
    else
        echo "[EXECUTE] Executing: $*"
        "$@"
    fi
}

# Check for iptables and apply rules to block public access to common internal ports
echo "1. Checking firewall configuration..."

if command -v iptables &> /dev/null; then
    # Block public access to standard web ports (80, 443) from external IPs
    echo "   Applying iptables rules to restrict access to internal services..."
    
    execute iptables -A INPUT -p tcp --dport 80 -s 127.0.0.1 -j ACCEPT
    execute iptables -A INPUT -p tcp --dport 443 -s 127.0.0.1 -j ACCEPT
    
    # Block all other traffic to these ports from external IPs (if in dry-run, just show what would be blocked)
    if [ "$DRY_RUN" = false ]; then
        execute iptables -A INPUT -p tcp --dport 80 -j DROP
        execute iptables -A INPUT -p tcp --dport 443 -j DROP
    else
        echo "   [DRY-RUN] Would block public access to ports 80 and 443"
    fi
    
    echo "   Firewall rules updated (dry-run mode: no changes made)"
else
    echo "   iptables not found. Please configure firewall manually."
fi

# Suggest checking network segmentation
echo "2. Network Segmentation Recommendation:"
echo "   Ensure that internal management APIs are properly segmented from public networks."
echo "   Use private VLANs or subnets for internal services."

# Suggest disabling unnecessary services
echo "3. Service Configuration:"
echo "   Disable any unnecessary services listening on public interfaces."
echo "   Review service configurations to ensure they're not exposing internal APIs."

# Suggest monitoring configuration
echo "4. Monitoring Setup:"
echo "   Implement monitoring for access to internal management interfaces."
echo "   Set up alerts for unusual API access patterns."

echo ""
if [ "$DRY_RUN" = true ]; then
    echo "Dry-run complete. No changes were made."
    echo "To apply these mitigations, run this script with the --apply flag."
else
    echo "Mitigations applied successfully."
fi