#!/usr/bin/env bash
# Linux account regression tests, using only disposable homes and keys.
set -euo pipefail
bin=$(realpath "${1:-target/debug/hobo-target}")
src=$(realpath crates)
base=$(mktemp -d)
trap 'rm -rf -- "$base"' EXIT
trap 'echo "::error::target regression failed on line $LINENO" >&2' ERR
env_script="$src/target/src/gpg-env.sh"
session="$base/session"
cat "$env_script" "$src/platform/src/session.sh" "$src/platform/src/interactive.sh" >"$session"
cat "$src/platform/src/probe.sh" "$env_script" "$src/platform/src/signing.sh" >"$base/doctor"
hash=$(cat "$env_script" "$src/target/src/git-gpg.sh" | sha256sum)
doctor(){
    local part key
    local -A fields=()
    env -u GNUPGHOME -u HOBO_GPG_SESSION bash "$base/doctor" probe 0 "$fp" "${hash%% *}" >"$base/result"
    while IFS= read -r -d '' part; do
        if [[ $part == *=* ]]; then fields[${part%%=*}]=${part#*=}; fi
    done <"$base/result"
    [[ ${fields[wrapper]} == current && ${fields[git_config]} == verified &&
       ${fields[default_keyboxd]} == enabled ]] || { declare -p fields; exit 1; }
    local summary=()
    for key in home source socket agent mapping public_key signing_key; do summary+=("${fields[$key]}"); done
    [[ "${summary[*]}" == "$1" ]] || { declare -p fields; exit 1; }
    shift
    for part in "$@"; do
        key=${part%%=*}
        [[ ${fields[$key]} == "${part#*=}" ]] || { declare -p fields; exit 1; }
    done
}
unset GNUPGHOME HOBO_GPG_SESSION GIT_CONFIG_GLOBAL XDG_CONFIG_HOME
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
cleanup_test_home(){
    # The shared socket may live in /run, outside the disposable HOME.
    (source "$env_script"; if shared_dir; then remove_mapping; fi) || :
    gpgconf --kill gpg-agent || :
    gpgconf --remove-socketdir 2>/dev/null || :
    rm -rf -- "$base"
}
trap cleanup_test_home EXIT
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'Test <dev@example.org>' ed25519 sign 1d
fp=$(gpg --with-colons --list-keys | awk -F: '$1=="fpr"{print $10;exit}')
profile=$(jq --arg fingerprint "$fp" --arg public "$(gpg --armor --export "$fp")" \
    '.identity.signing={$fingerprint,$public}' <<<"$profile")
apply deploy
current
git init -q
shared="$HOME/.config/hobo/gnupg"
extra=$(gpgconf --list-dirs agent-extra-socket)
mkdir -m700 .ssh .gnupg
echo use-keyboxd >.gnupg/common.conf
ln -s "$extra" .ssh/dev-gpg.sock
socket(){ GNUPGHOME="$shared" gpgconf --list-dirs agent-socket; }
doctor "isolated external present verified missing verified skipped"
test ! -L "$(socket)"
test ! -e "$shared/trustdb.gpg"
# Ordinary SSH and an IDE with an unrelated GNUPGHOME both use the Git wrapper.
env -u GNUPGHOME git commit --allow-empty -qm ordinary
sock=$(socket)
test "$(readlink "$sock")" = "$HOME/.ssh/dev-gpg.sock"
doctor "isolated external present verified linked verified verified"
mv .config/hobo/signing.gpg ring-backup
doctor "isolated external present verified linked failed skipped" public_key_error=missing
mv ring-backup .config/hobo/signing.gpg
mkdir mock
printf '#!/bin/sh\nexit 1\n' >mock/gpg-connect-agent
chmod 700 mock/gpg-connect-agent
PATH="$HOME/mock:$PATH" doctor "isolated external present failed linked verified skipped" agent_error=unreachable
for reason in timeout dependency rejected protocol; do
    case "$reason" in
        timeout) action='exit 124' ;;
        dependency) action='exit 127' ;;
        rejected) action='echo "ERR 67109115 Forbidden"' ;;
        protocol) action='echo unexpected' ;;
    esac
    printf '#!/bin/sh\n%s\n' "$action" >mock/gpg-connect-agent
    PATH="$HOME/mock:$PATH" doctor "isolated external present failed linked verified skipped" "agent_error=$reason"
done
rm mock/gpg-connect-agent
printf '#!/bin/sh\nexit 2\n' >mock/gpg
chmod 700 mock/gpg
PATH="$HOME/mock:$PATH" doctor "isolated external present verified linked failed skipped" public_key_error=command
rm mock/gpg
# Healthy signing must resolve the socket once, without trying to create it.
export REAL_GPGCONF=$(command -v gpgconf)
cat >mock/gpgconf <<'SCRIPT'
#!/bin/bash
printf '%s\n' "$*" >>"$HOME/conf-calls"
exec "$REAL_GPGCONF" "$@"
SCRIPT
chmod 700 mock/gpgconf
PATH="$HOME/mock:$PATH" git commit --allow-empty -qm healthy
test "$(cat conf-calls)" = "--list-dirs agent-socket"
printf '#!/bin/sh\ntouch "$HOME/probed"\nexit 124\n' >mock/gpg-connect-agent
chmod 700 mock/gpg-connect-agent
PATH="$HOME/mock:$PATH" git verify-commit HEAD
test ! -e probed
test "$(cat conf-calls)" = "--list-dirs agent-socket"
unlink "$sock"
GNUPGHOME="$HOME/.gnupg" git commit --allow-empty -qm ide
test "$(readlink "$(socket)")" = "$HOME/.ssh/dev-gpg.sock"
unlink .ssh/dev-gpg.sock
doctor "isolated external missing skipped linked verified skipped"
reject git commit --allow-empty -qm lost
ln -s "$extra" .ssh/dev-gpg.sock
git commit --allow-empty -qm reconnected
unlink "$sock"
ln -s "$HOME/foreign" "$sock"
doctor "isolated external present verified conflict skipped skipped"
reject git commit --allow-empty -qm conflict
git verify-commit HEAD
test "$(readlink "$sock")" = "$HOME/foreign"
unlink "$sock"
unlink .ssh/dev-gpg.sock
dead=$(mktemp -d /tmp/hobo.XXXXXXXXXXXX)
orphan="$shared/${dead##*/}"
ln -s "$dead" "$orphan"
rmdir "$dead"
foreign="$shared/hobo.0123456789XX"
ln -s "$HOME/foreign" "$foreign"
doctor "isolated external missing skipped missing verified skipped"
test -L "$orphan"
# Even if a private key is available in the inherited home, don't use it.
reject git commit --allow-empty -qm disconnected
test ! -L "$orphan"
test -L "$foreign"
unlink "$foreign"
git verify-commit HEAD
ln -s "$extra" .ssh/dev-gpg.sock
git commit --allow-empty -qm test
git tag -m test test
git verify-commit HEAD
git verify-tag test
test "$fp" = "$(git log -1 --format=%GF)"
unlink .ssh/dev-gpg.sock
grant=$(mktemp -d /tmp/hobo.XXXXXXXXXXXX)
ln -s "$extra" "$grant/forward"
cat >shell <<'SCRIPT'
#!/bin/bash
set -eu
test "$GNUPGHOME" = "$HOBO_GPG_SESSION/gnupg"
git commit --allow-empty -qm forwarded
env -u GNUPGHOME -u HOBO_GPG_SESSION git commit --allow-empty -qm workbench
# A live route that times out must not silently redirect signing to another agent.
ln -s "$HOBO_GPG_SESSION/forward" .ssh/dev-gpg.sock
if env -u GNUPGHOME -u HOBO_GPG_SESSION PATH="$HOME/mock:$PATH" git commit --allow-empty -qm timeout; then exit 1; fi
test -e probed
unlink .ssh/dev-gpg.sock
# A closed Unix socket remains on disk. The authorized interactive agent
# remains usable from the IDE without removing the external socket.
python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.close()' "$HOME/.ssh/dev-gpg.sock"
env -u GNUPGHOME -u HOBO_GPG_SESSION git commit --allow-empty -qm stale
test -S .ssh/dev-gpg.sock
unlink .ssh/dev-gpg.sock
second=$(mktemp -d /tmp/hobo.XXXXXXXXXXXX)
shared="$HOME/.config/hobo/gnupg"
ln -s "$HOBO_GPG_SESSION/forward" "$second/forward"
ln -s "$second" "$shared/${second##*/}"
if env -u GNUPGHOME -u HOBO_GPG_SESSION git commit --allow-empty -qm ambiguous; then exit 1; fi
git tag -m forwarded forwarded
env -u GNUPGHOME -u HOBO_GPG_SESSION git verify-commit HEAD
env -u GNUPGHOME -u HOBO_GPG_SESSION git verify-tag forwarded
unlink "$shared/${second##*/}"
unlink "$second/forward"
rmdir "$second"
git verify-commit HEAD
git verify-tag forwarded
test ! -d "$GNUPGHOME/private-keys-v1.d"
SCRIPT
chmod 700 shell
SHELL="$HOME/shell" timeout 20 bash "$session" "$grant"
test ! -e "$grant"
test ! -L "$shared/${grant##*/}"
reject git commit --allow-empty -qm revoked
test "$fp" = "$(git log -1 --format=%GF)"
test "$(cat .gnupg/common.conf)" = use-keyboxd
test "$(ls -A .gnupg)" = common.conf
current
ln -s "$dead" "$orphan"
apply restore
test ! -L "$sock"
test ! -L "$orphan"
test ! -e "$shared/common.conf"
test ! -e "$shared/gpg.conf"
apply deploy
current
echo 'Linux account regression passed'
