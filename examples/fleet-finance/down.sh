#!/bin/sh
# Stop the lab and remove its containers, volumes and network. podman-compose 1.0.6 leaves the
# network behind after `down -v`, so it is removed here; Docker Compose has already removed it.
# Usage: ./down.sh [podman|docker]
runtime=${1:-podman}
case $runtime in
  podman) podman-compose down -v ;;
  *) "$runtime" compose down -v ;;
esac
"$runtime" network rm fleet-lab_fleet-lab 2>/dev/null
exit 0
