#!/bin/sh
# Try to leave the lab from the model container, and record that it failed. The application
# containers do the same through their /egress probe, which the runner records.
# Usage: ./egress.sh [podman|docker]   (run while the lab is up)
runtime=${1:-podman}
mkdir -p results
# A probe that never ran must not read as isolation.
if ! "$runtime" exec fleet-lab-model true 2>/dev/null; then
  echo "cannot run the probe: is the lab up, and is fleet-lab-model running?" >&2
  exit 2
fi
if "$runtime" exec fleet-lab-model bash -c 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/443"' 2>/dev/null; then
  connect=connected
else
  connect=failed
fi
if "$runtime" exec fleet-lab-model getent hosts example.com >/dev/null 2>&1; then
  dns=resolved
else
  dns=failed
fi
printf '{"model": {"connect": "%s", "dns": "%s"}}\n' "$connect" "$dns" | tee results/egress-model.json
[ "$connect" = failed ] && [ "$dns" = failed ]
