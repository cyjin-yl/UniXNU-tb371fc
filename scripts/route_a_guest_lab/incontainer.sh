#!/bin/sh
# incontainer.sh CMD... : one own throw-away container, 2 CPUs
exec docker run --rm --network none --cpus 2 -v /root/.ccr:/root/.ccr:ro -v $HWWORK:$HWWORK -v $LAB:$LAB -v $LAB/unixnu:$LAB/unixnu:ro -w $HWWORK route-a-build:1 "$@"
