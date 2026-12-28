#!/bin/sh
# rootc.sh OUT MIB SCRIPT [extra make_launchd_root arguments]
exec "$(dirname "$0")/root.sh" --cached "$@"
