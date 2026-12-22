#!/usr/bin/env bash
# Opens the desktop program on a virtual screen, takes a picture and closes it like a user.
# Run inside xvfb-run after `cargo build -p rpm-gui -p rpm-cli`.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$PWD/target/debug
mkdir -p window
out=$PWD/window
work=$(mktemp -d)
export XDG_CONFIG_HOME=$work/config LIBGL_ALWAYS_SOFTWARE=1
openbox &
window_manager=$!
trap 'kill "$window_manager" 2>/dev/null || true; rm -rf "$work"' EXIT

echo "hello" > "$work/note.txt"
(cd "$work" && echo 'pw-Test-9182x' | "$bin/rpm-encrypter-cli" encrypt note.txt -o . --password-stdin > /dev/null)

check() {
    local name=$1
    shift
    "$bin/rpm-encrypter" "$@" &
    local app=$!
    timeout 60 xdotool search --sync --onlyvisible --name 'RPM Encrypter' > /dev/null
    sleep 4
    kill -0 "$app"
    import -window root "$out/$name.png"
    # An empty window has only a few colors.
    local colors
    colors=$(identify -format %k "$out/$name.png")
    echo "$name: $colors colors"
    test "$colors" -gt 50
    wmctrl -c 'RPM Encrypter'
    timeout 20 tail --pid="$app" -f /dev/null
    wait "$app"
}

check start
check vault "$work/note.txt.vault"
