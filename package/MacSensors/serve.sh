#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# The sensor DSP reads its settings and most of its own program from this side: hexagonrpcd serves them.
# The files are the tablet's own, as tb371fc-mainline's settings/sensors/install.sh lays them out. The DSP writes the registry again at each
# start, so it gets a copy.
files=/usr/local/share/qcom/sm8250/Lenovo/tb371fc
copy=/private/var/db/tablet-sensors
[ -d $files/sensors/registry ] || { echo "sensors: no files of the DSP in $files"; exec sleep 2147483647; }
until [ -c /dev/fastrpc-sdsp ]; do sleep 2; done
if [ ! -d $copy ]; then
	mkdir -p -m 700 $copy.new && cp -Rp $files/sensors/registry $files/sensors/sns_reg_version $copy.new/ && mv $copy.new $copy || exit 1
fi
exec /usr/local/bin/hexagonrpcd -f /dev/fastrpc-sdsp -d sdsp -s -R $files -w $copy
