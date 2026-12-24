# Invoked as bash -c with a mode and a validated numeric port.
set -eu
export LC_ALL=C
mode=$1 port=$2
[[ $(uname -s) == Linux ]]
owned=false
if ((port)); then
    tables=(/proc/net/tcp)
    if [[ -e /proc/net/tcp6 ]]; then tables+=(/proc/net/tcp6); fi
    entries=$(awk -v port="$(printf '%04X' "$port")" '
        $4=="0A" {
            split($2,a,":")
            if (a[2]==port) {
                scope=(a[1]=="0100007F" || a[1]=="00000000000000000000000001000000") ? "loopback" : "other"
                print scope,$8,(FILENAME=="/proc/net/tcp" ? "tcp" : "tcp6")
            }
        }' "${tables[@]}")
    if [[ -n $entries ]]; then
        owned=true
        while read -r scope uid family; do
            if [[ $scope != loopback || $uid != "$UID" ]]; then owned=false; fi
        done <<< "$entries"
    fi
fi
if [[ $mode == guard ]]; then
    if [[ $owned != true ]]; then echo "Expected an account-owned loopback listener" >&2; exit 1; fi
    # EOF from the controller closes this tunnel.
    read -r -n1 || :
    exit
fi
printf '%s\0' "$(id -un)" "$(uname -m)" "${SHELL##*/}"
for tool in git gpg ssh-keygen bash gpgconf timeout sha256sum; do
    if command -v "$tool" >/dev/null; then printf '%s\0' true; else printf '%s\0' false; fi
done
if [[ -S ${SSH_AUTH_SOCK:-} ]] && timeout 3 ssh-add -l >/dev/null 2>&1; then
    printf '%s\0' true
else
    printf '%s\0' false
fi
if [[ -f $HOME/.config/hobo/signing.gpg ]]; then printf '%s\0' true; else printf '%s\0' false; fi
if ((port)); then
    tcp=false
    if timeout 2 bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' hobo "$port" 2>/dev/null; then tcp=true; fi
    printf '%s\0' "$entries" "$owned" "$tcp"
    if [[ $mode != probe ]]; then
        curl_ok=false verified=false
        if command -v curl >/dev/null; then curl_ok=true; fi
        if [[ $owned == true && $tcp == true && $curl_ok == true ]] &&
            curl -q --noproxy '' --proxy "$mode://127.0.0.1:$port" -fsSI --max-time 8 https://github.com/ >/dev/null; then
            verified=true
        fi
        printf '%s\0' "$curl_ok" "$verified"
    fi
fi
if [[ $# == 4 ]]; then
    if command -v gpg-connect-agent >/dev/null; then printf '%s\0' true; else printf '%s\0' false; fi
    default_keyboxd=undetected
    if grep -Eq '^[[:space:]]*use-keyboxd([[:space:]]|$)' "${GNUPGHOME:-$HOME/.gnupg}/common.conf" 2>/dev/null; then
        default_keyboxd=enabled
    fi
fi
