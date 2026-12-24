#!/usr/bin/env bash
# A private loopback sshd and agent. Only run inside the ephemeral Linux CI job.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && $UID != 0 ]]
umask 077
bin=$(realpath "${1:-target/debug/hobo}")
peer=$(realpath target/debug/examples/loopback)
base=$(mktemp -d "$HOME/hobo.XXXXXXXX")
remote=$base/target
mkdir "$base/controller" "$remote" "$base/tools"
export HOME="$base/controller" HOBO_HOME="$base/controller/hobo" GIT_CONFIG_NOSYSTEM=1
export HOBO_NO_UPDATE_CHECK=1
export PATH="$base/tools:/usr/bin:/bin" LANG=C.UTF-8
unset GNUPGHOME GIT_CONFIG_GLOBAL XDG_CONFIG_HOME
cd "$HOME"
hobo(){ "$bin" --json "$@" | jq -ce '.result'; }
cleanup(){
    set +e
    for name in demo second; do hobo service stop "$name" >/dev/null; done
    if [[ -n ${server:-} ]]; then kill "$server"; wait "$server"; fi
    if [[ -n ${daemon:-} ]]; then kill "$daemon"; wait "$daemon"; fi
    gpgconf --kill gpg-agent
    rm -rf -- "$base"
}
trap cleanup EXIT
trap 'echo "::error::SSH integration failed on line $LINENO" >&2' ERR
wait_for(){
    local deadline=$((SECONDS+25))
    until "$@" 2>/dev/null; do
        if ((SECONDS>=deadline)); then echo "timeout waiting for $1"; return 1; fi
        sleep .2
    done
}
available(){ "$peer" check "$1"; }
offline(){ ! available "$1"; }
for name in host login git; do ssh-keygen -q -t ed25519 -N '' -f "$name"; done
ssh-add git
cat login.pub git.pub >"$base/authorized_keys"
cp git.pub "$remote/"
port=$("$peer" port)
user=$(id -un)
echo "[127.0.0.1]:$port $(cat host.pub)" >"$base/known"
cat >"$base/config" <<EOF
Host demo second
  IdentityFile $HOME/login
Host fixture-git
  IdentityFile $remote/git.pub
Host *
  HostName 127.0.0.1
  Port $port
  User $user
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking yes
  UserKnownHostsFile $base/known
EOF
cat >"$base/tools/ssh" <<EOF
#!/bin/sh
exec /usr/bin/ssh -F "$base/config" "\$@"
EOF
cat >"$base/session" <<EOF
#!/bin/bash
set -eu
export HOME="$remote" SHELL=/bin/bash
cd "\$HOME"
unset GNUPGHOME
exec /bin/bash -c "\$SSH_ORIGINAL_COMMAND"
EOF
chmod 700 "$base/tools/ssh" "$base/session"
cat >"$base/sshd_config" <<EOF
ListenAddress 127.0.0.1
Port $port
HostKey $HOME/host
PidFile $base/sshd.pid
AuthorizedKeysFile $base/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
StrictModes yes
AllowUsers $user
GatewayPorts no
AllowAgentForwarding yes
AllowTcpForwarding remote
AllowStreamLocalForwarding remote
ForceCommand $base/session
EOF
env -i PATH=/usr/bin:/bin /usr/sbin/sshd -D -e -f "$base/sshd_config" &
daemon=$!
wait_for test -f "$base/sshd.pid"
ssh demo true
git init -q --bare "$base/fixture.git"
git config --global user.name 'Hobo CI'
git config --global user.email demo@example.org
export GNUPGHOME="$HOME/test-keyring"
mkdir -m700 "$GNUPGHOME"
: >"$GNUPGHOME/common.conf"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'Hobo CI <demo@example.org>' ed25519 sign 1d
fp=$(gpg --with-colons --list-keys | awk -F: '$1=="fpr"{print $10;exit}')
git config --global user.signingkey "$fp"
extra=$(gpgconf --list-dirs agent-extra-socket)
upstream=$("$peer" port)
"$peer" serve "$upstream" &
server=$!
wait_for available "$upstream"
reverse=$("$peer" port)
hobo collect --ssh-public git.pub >/dev/null
hobo add demo --proxy "$reverse" --share-route >/dev/null
hobo export demo -o "$HOME/bundle.json" >/dev/null
jq -e 'has("route")==false and has("machines")==false' bundle.json
jq -e --arg user "$user" --argjson port "$port" '.machines.demo.route=={hostname:"127.0.0.1",$user,$port}' "$HOBO_HOME/profile.json"
cat >"$remote/.bashrc" <<EOF
case "\$-" in *i*) ;; *) return;; esac
set -eu
export GIT_SSH_COMMAND="/usr/bin/ssh -F $base/config"
test -S "\$SSH_AUTH_SOCK"
ssh-add -l > agent-check
git init -q repo
cd repo
git commit --allow-empty -qm test
git tag -m test test
git verify-commit HEAD
git verify-tag test
test "\$(git log -1 --format=%GF)" = "$fp"
git push -q fixture-git:$base/fixture.git HEAD:refs/heads/e2e
git ls-remote --exit-code fixture-git:$base/fixture.git refs/heads/e2e
printf '%s' "\$SSH_AUTH_SOCK" > ../forwarded-path
exit 0
EOF
hobo deploy demo | jq -e '.mode=="preview"'
hobo deploy demo --apply --accept-signing
hobo diff demo | jq -e '.changes==[]'
hobo service start demo --local-port "$upstream"
wait_for available "$reverse"
if "$bin" --json service start demo --local-port "$upstream"; then exit 1; fi
hobo doctor demo | jq -e '.loopback_owned and .signing.socket=="missing" and .signing.public_key=="verified"'
hobo doctor demo --check-agents | jq -e '.checks.ssh=="verified" and .checks.gpg=="verified"'
hobo test demo --approve | jq -e '.failed==0 and .checks.commit=="verified" and .checks.tag=="verified" and .checks.github=="skipped"'
# An independent remote process must sign without inheriting a connect shell.
mkdir -p -m700 "$remote/.ssh"
ssh -o ExitOnForwardFailure=yes -R "$remote/.ssh/dev-gpg.sock:$extra" demo \
    'git init -q editor && cd editor && git commit --allow-empty -qm editor && git verify-commit HEAD'
if [[ -S "$remote/.ssh/dev-gpg.sock" ]]; then unlink "$remote/.ssh/dev-gpg.sock"; fi
# Only this PTY represents an interactive user. Keep CI set for unattended calls.
env -u CI script -qefc "'$bin' connect demo --agent --gpg '$extra' --ttl 40" /dev/null </dev/null
test -s "$remote/forwarded-path"
forwarded=$(cat "$remote/forwarded-path")
wait_for test ! -e "$forwarded"
hobo status --live | jq -e '.machines[0]|.configuration=="current" and .tcp and (.ssh_forward|not) and (.gpg_forward|not)'
available "$reverse"
test -z "$(find "$remote" \( -name '*.key' -o -name '.hobo-run.*' \) -print -quit)"
test ! -e "$remote/.gnupg"
sessions=$(cat "/proc/$daemon/task/$daemon/children")
test -n "$sessions"
second=$("$peer" port)
hobo add second --proxy "$second" >/dev/null
hobo service start second --local-port "$upstream"
wait_for available "$second"
for pid in $sessions; do
    if [[ $(ps -o ppid= -p "$pid" | tr -d ' ') == "$daemon" ]]; then kill "$pid" || :; fi
done
wait_for offline "$reverse"
available "$second"
wait_for available "$reverse"
available "$second"
kill "$server"; wait "$server" || :; server=
wait_for offline "$reverse"
"$peer" serve "$upstream" &
server=$!
wait_for available "$reverse"
wait_for available "$second"
hobo service stop demo
wait_for offline "$reverse"
available "$second"
hobo service stop second
wait_for offline "$second"
hobo restore demo --apply --accept-signing
test ! -e "$remote/.gitconfig"
hobo sync --all | jq -e '.targets[0].skipped=="paused"'
test ! -e "$remote/.gitconfig"
echo 'SSH, signing, tunnel recovery and cleanup passed'
