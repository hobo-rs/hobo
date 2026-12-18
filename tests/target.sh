#!/usr/bin/env bash
# Linux account regression tests, using only disposable homes and keys.
set -euo pipefail
bin=$(realpath "${1:-target/debug/hobo-target}")
session=$(realpath crates/platform/src/session.sh)
base=$(mktemp -d)
trap 'rm -rf -- "$base"' EXIT
trap 'echo "::error::target regression failed on line $LINENO" >&2' ERR
unset GNUPGHOME GIT_CONFIG_GLOBAL XDG_CONFIG_HOME
export GIT_CONFIG_NOSYSTEM=1
new_home(){
    HOME=$(mktemp -d "$base/home.XXXXXX"); export HOME
    cd "$HOME"
    profile='{"schema":1,"identity":{"name":"Example","email":"dev@example.org"},"proxy":17897}'
}
req(){
    local action=$1 plan= auth=false alternate=false
    shift
    for option in "$@"; do
        case "$option" in
            authorize) auth=true;;
            alternate) alternate=true;;
            *) plan=$option;;
        esac
    done
    jq -cn --arg action "$action" --arg plan "$plan" --argjson authorize "$auth" \
       --argjson alternate "$alternate" --argjson profile "$profile" \
       '{$action,$profile,$authorize,$alternate} + (if $plan=="" then {} else {$plan} end)' | "$bin"
}
apply(){
    local token
    token=$(req "$@" | jq -er .plan) || return 1
    req "$@" "$token" >/dev/null
}
reject(){ if "$@" >/dev/null; then echo "unexpected success: $1 $2" >&2; exit 1; fi; }
current(){ req deploy | jq -e '.changes==[]' >/dev/null; }
new_home
printf '[user]\n name = private-example\n' >.gitconfig
printf '# export SSH_AUTH_SOCK=commented\nif true; then export SSH_AUTH_SOCK=/stale; fi\n' >.zshenv
check=$(req deploy)
jq -e '(.conflicts|length)==2 and (.conflicts[0]|contains("user.name")) and (.conflicts[1]|contains(".zshenv:2"))' <<<"$check"
if grep -qE 'private-example|/stale' <<<"$check"; then exit 1; fi
echo '# clean' >.zshenv
reject req deploy "$(jq -r .plan <<<"$check")"
rm .gitconfig
apply deploy
req deploy | jq -e 'has("conflicts")|not'
apply restore
new_home
printf '# before\n' >.bashrc
apply deploy
current
echo '# after' >>.bashrc
apply restore
diff -u <(printf '# before\n# after\n') .bashrc
test ! -e .gitconfig
new_home
token=$(req deploy | jq -er .plan)
echo manual >.bashrc
reject req deploy "$token"
test ! -e .gitconfig
for kind in socks5 https http; do
    profile=$(jq --arg k "$kind" '.proxy_kind=$k' <<<"$profile")
    apply deploy
    grep -q "${kind/socks5/socks5h}://127.0.0.1:17897" .bashrc
done
profile=$(jq '.proxy_kind="invalid"' <<<"$profile")
reject req deploy
grep -q http://127.0.0.1:17897 .bashrc
sed -i 's/17897/12345/g' .bashrc
reject req restore
grep -q 12345 .bashrc

new_home
authfile=.ssh/authorized_keys
for name in first second; do ssh-keygen -q -t ed25519 -N '' -f "$name"; done
first=$(cut -d' ' -f1,2 first.pub)
second=$(cut -d' ' -f1,2 second.pub)
profile=$(jq --arg k "$first" '.identity.ssh_public=$k' <<<"$profile")
mkdir .ssh
printf '# manual' >"$authfile"
reject apply deploy
apply deploy authorize
grep -Fq "$first" "$authfile"
reject apply clean authorize
apply clean authorize alternate
cmp <(printf '# manual') "$authfile"
echo "restrict $first" >"$authfile"
apply deploy
cmp <(echo "restrict $first") "$authfile"
rm "$authfile"
apply deploy authorize
profile=$(jq --arg k "$second" '.identity.ssh_public=$k' <<<"$profile")
apply deploy authorize
grep -Fq "$first" "$authfile"
grep -Fq "$second" "$authfile"
current
req deploy alternate | jq -e '.retiring_logins|length==1' >/dev/null
apply deploy alternate authorize
if grep -Fq "$first" "$authfile"; then exit 1; fi
grep -Fq "$second" "$authfile"
apply restore alternate authorize
test ! -e "$authfile"

new_home
printf original >.bashrc
chmod 640 .bashrc
token=$(req deploy | jq -er .plan)
chmod 600 .bashrc
reject req deploy "$token"
apply deploy
state=.config/hobo/deployment.json
# Spaced JSON written by the previous adapter must remain unchanged.
jq -S . "$state" >old
cp old "$state"
current
cmp old "$state"
profile=$(jq '.proxy=18181' <<<"$profile")
apply deploy
jq -e '.[".bashrc"].mode==384' "$state" >/dev/null
jq '.owner=[0,"/other"]' "$state" >bad
cp bad "$state"
reject req restore
new_home
ln -s /dev/null .bashrc
reject req deploy
new_home
apply deploy
rm "$state"
reject req clean
reject req restore
grep -q 17897 .bashrc

new_home
# A disposable HOME can still share the user's default keyboxd runtime socket.
export GNUPGHOME="$HOME/test-keyring"
mkdir -m700 "$GNUPGHOME"
: >"$GNUPGHOME/common.conf"
trap 'gpgconf --kill gpg-agent || :; gpgconf --remove-socketdir 2>/dev/null || :; rm -rf -- "$base"' EXIT
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'Test <dev@example.org>' ed25519 sign 1d
fp=$(gpg --with-colons --list-keys | awk -F: '$1=="fpr"{print $10;exit}')
profile=$(jq --arg fingerprint "$fp" --arg public "$(gpg --armor --export "$fp")" \
    '.identity.signing={$fingerprint,$public}' <<<"$profile")
apply deploy
current
git init -q
git commit --allow-empty -qm test
git tag -m test test
git verify-commit HEAD
git verify-tag test
test "$fp" = "$(git log -1 --format=%GF)"
mkdir -m700 session
ln -s "$(gpgconf --list-dirs agent-extra-socket)" session/forward
cat >shell <<'SCRIPT'
#!/bin/bash
set -eu
test "$GNUPGHOME" = "$HOME/session/gnupg"
git commit --allow-empty -qm forwarded
git tag -m forwarded forwarded
git verify-commit HEAD
git verify-tag forwarded
test ! -d "$GNUPGHOME/private-keys-v1.d"
SCRIPT
chmod 700 shell
SHELL="$HOME/shell" timeout 20 bash "$session" "$HOME/session"
test ! -e session
test "$fp" = "$(git log -1 --format=%GF)"
echo 'Linux account regression passed'
