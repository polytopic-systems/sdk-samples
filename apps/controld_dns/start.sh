#!/bin/bash
# Restart the service at once if it dies: while it is down, every lookup needs a retry.
trap 'kill "$child" 2>/dev/null; exit 0' TERM INT
while true; do
    cppython controld_dns.py &
    child=$!
    wait "$child"
    sleep 1
done
