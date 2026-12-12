#!/bin/bash
set -euo pipefail

# Only signal the process that still holds the instance file.
file=/run/tcp-tarpit.pid
if [[ ! -s "$file" ]]; then
    echo "TCP Tarpit is not running."
    exit 0
fi
read -r pid fd < "$file"
if [[ ! "$pid" =~ ^[1-9][0-9]*$ || ! "$fd" =~ ^[0-9]+$ || "$pid" == 1 ]] ||
   [[ ! "/proc/$pid/fd/$fd" -ef "$file" ]]; then
    echo "No matching TCP Tarpit process. No signal sent." >&2
    exit 1
fi
kill -TERM "$pid"
echo "Requested a clean TCP Tarpit shutdown."
