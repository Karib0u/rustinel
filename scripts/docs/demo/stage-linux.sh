#!/bin/bash
# Record one scenario on a Linux host, next to whatever is installed there:
#
#     sudo ./stage-linux.sh <rustinel-linux.tar.gz> <scenario> <output directory>
#
# The shells run in private mount and hostname namespaces, with empty /home and
# /tmp, so a managed Rustinel install, the real hostname, and home directories
# stay out of the recording and are not changed.
set -euo pipefail

if [ -z "${DEMO_WORK:-}" ]; then
  # Work from /run: the namespace hides /home and /tmp, where the inputs may be.
  work=$(mktemp -d /run/rustinel-demo.XXXXXX)
  trap 'rm -rf "$work"' EXIT
  cp "$(dirname "$0")"/*.sh "$(dirname "$0")/record.py" "$work/"
  cp "$1" "$work/release.tar.gz"
  cp "$2" "$work/"
  DEMO_WORK=$work unshare --mount --uts --propagation private \
    /bin/bash "$work/stage-linux.sh" "$(basename "$2" .scenario)"
  mkdir -p "$3"
  cp "$work"/out/*.cast "$3/"
  exit
fi

name=$1
hostname demo-linux
for dir in /etc/rustinel /opt/rustinel /home /tmp; do
  [ ! -d "$dir" ] || mount -t tmpfs tmpfs "$dir"
done
chmod 1777 /tmp
printf '127.0.0.1 localhost demo-linux\n' > "$DEMO_WORK/hosts"
mount --bind "$DEMO_WORK/hosts" /etc/hosts

export HOME=/home/demo LANG=C.UTF-8 LC_ALL=C.UTF-8 TERM=xterm-256color
mkdir -p "$HOME/rustinel"
cd "$HOME/rustinel"
tar xzf "$DEMO_WORK/release.tar.gz" --strip-components=1 --no-same-owner
printf 'PS1="\\[\\e[38;5;208m\\]$\\[\\e[0m\\] "\nunset HISTFILE\n' > "$HOME/.bashrc"
if [ -f "$DEMO_WORK/setup-$name.sh" ]; then
  bash "$DEMO_WORK/setup-$name.sh"
fi

python3 "$DEMO_WORK/record.py" "$DEMO_WORK/$name.scenario" "$DEMO_WORK/out"
