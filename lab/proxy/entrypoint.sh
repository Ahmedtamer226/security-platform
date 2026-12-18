#!/bin/sh
# Render an empty containment include, start the sync loop, then run nginx in the foreground.
set -eu
python3 /opt/blue/containment_sync.py --init
python3 /opt/blue/containment_sync.py &
exec nginx -g 'daemon off;'
