#!/bin/bash
# Read-only exposure check: look for NiFi / Karaf / Airflow management services
# and config files in the current environment. No network scanning.
set -u
echo "== running processes (management services) =="
ps -eo pid,user,args 2>/dev/null | grep -Ei 'nifi|karaf|airflow|jboss|tomcat|wildfly|camunda|camel' | grep -v grep || echo "none found"
echo "== listening ports (local) =="
ss -ltnp 2>/dev/null | grep -E '8080|8181|8443|8888|5000|8791' || echo "none found"
echo "== config files containing suspicious filenames (read-only) =="
find /etc /opt /usr/local /home/mind/bots/cipher -maxdepth 4 \( -iname '*nifi*' -o -iname '*karaf*' -o -iname '*airflow*' \) 2>/dev/null | head -50
echo "== done =="
