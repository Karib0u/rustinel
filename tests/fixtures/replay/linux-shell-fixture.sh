#!/bin/sh
# Benign activity for the checked-in Linux replay fixture.
#
# Run while `rustinel capture` is recording, then stop the capture with Ctrl-C.
# It decodes and runs an encoded shell command, writes one marker file, and runs
# a few ordinary commands that no fixture rule matches.
set -eu

marker=/tmp/rustinel-replay-fixture.txt

/usr/bin/id >/dev/null
/usr/bin/ls /etc >/dev/null

# echo "rustinel replay fixture"
/bin/sh -c 'echo ZWNobyAicnVzdGluZWwgcmVwbGF5IGZpeHR1cmUiCg== | /usr/bin/base64 -d | /bin/sh'

echo 'rustinel replay fixture' >"$marker"
/usr/bin/wc -c "$marker"
rm -f "$marker"
