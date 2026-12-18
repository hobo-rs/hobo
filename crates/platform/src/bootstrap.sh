# One SSH connection carries the architecture, executable and request.
set -eu
umask 077
test "$(uname -s)" = Linux
uname -m
IFS=' ' read -r size checksum
case "$size" in ''|*[!0-9]*) exit 1;; esac
test "$size" -le 16777216
dir=$(mktemp -d "$HOME/.hobo-run.XXXXXXXX")
trap 'rm -f -- "$dir/helper"; rmdir -- "$dir"' EXIT
trap 'exit 1' HUP INT TERM
head -c "$size" > "$dir/helper"
actual=$(sha256sum < "$dir/helper")
test "${actual%% *}" = "$checksum"
chmod 700 "$dir/helper"
"$dir/helper"
