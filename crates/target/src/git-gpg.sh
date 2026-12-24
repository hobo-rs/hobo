#!/bin/bash
# Scope this environment to Git's GPG subprocess.
set -eu
umask 077
base="$HOME/.config/hobo"
shared="$base/gnupg"
ring="$base/signing.gpg"
forward="$HOME/.ssh/dev-gpg.sock"
source_kind=external
export GNUPGHOME="$shared"

private_dir() {
    [[ -d $1 && ! -L $1 && -O $1 && $(stat -c %a -- "$1") == 700 ]]
}

session_dir() {
    [[ $1 =~ ^/tmp/hobo\.[a-zA-Z0-9]{12}$ ]] && private_dir "$1" &&
        [[ -S $1/forward && -O $1/forward ]]
}

select_home() {
    local entry dir selected=
    [[ ! -L $HOME/.config && ! -L $base ]] && private_dir "$shared" || return 1
    # An interactive connect or an isolated agent test must never switch agents.
    if [[ -n ${HOBO_GPG_SESSION:-} ]]; then
        selected=$HOBO_GPG_SESSION
        session_dir "$selected" || return 1
    elif [[ ! -S $forward ]]; then
        # A separate IDE/SSH process can use one live interactive grant. Test
        # sessions never register. Do not guess between multiple controllers.
        for entry in "$shared"/hobo.*; do
            [[ -L $entry ]] || continue
            dir="/tmp/${entry##*/}"
            [[ $(readlink -- "$entry") == "$dir" ]] && session_dir "$dir" || continue
            if [[ -n $selected ]]; then source_kind=ambiguous; return 1; fi
            selected=$dir
        done
    fi
    if [[ -n $selected ]]; then
        source_kind=session
        GNUPGHOME="$selected/gnupg"
        forward="$selected/forward"
    fi
    private_dir "$GNUPGHOME" &&
        [[ -f $GNUPGHOME/common.conf && ! -L $GNUPGHOME/common.conf && ! -s $GNUPGHOME/common.conf &&
           -f $GNUPGHOME/gpg.conf && ! -L $GNUPGHOME/gpg.conf && $(cat "$GNUPGHOME/gpg.conf") == no-autostart ]]
}

socket_path() {
    sock=$(gpgconf --list-dirs agent-socket) || return 1
    [[ $sock == "$GNUPGHOME/S.gpg-agent" ||
       $sock =~ ^/run/(user/$UID/gnupg|gnupg/user/$UID)/d\.[a-z0-9]+/S\.gpg-agent$ ]] &&
        private_dir "${sock%/*}"
}

mapping() {
    if [[ -L $sock && $(readlink -- "$sock") == "$forward" ]]; then
        echo linked
    elif [[ -e $sock || -L $sock ]]; then
        echo conflict
    else
        echo missing
    fi
}

agent_version() {
    local reply
    [[ -S $forward && -O $forward ]] || return 1
    reply=$(timeout 5 gpg-connect-agent --no-autostart --raw-socket "$forward" 'GETINFO version' /bye 2>/dev/null) || return 1
    [[ $reply =~ ^D\ ([a-zA-Z0-9.+_-]+)$'\n'OK$ ]] || return 1
    printf '%s' "${BASH_REMATCH[1]}"
}

gpg_args=(--no-options --no-autostart --no-default-keyring --keyring "$ring")
# HOBO_DIAGNOSE

fail() { echo "hobo: $1" >&2; exit 1; }
select_home || fail "Cannot select an isolated GPG home ($source_kind). Check hobo doctor."
[[ -f $ring && ! -L $ring ]] || fail "Missing Hobo public keyring."
gpgconf --create-socketdir 2>/dev/null || :
socket_path || fail "No isolated GPG socket available."
if [[ -S $forward && ! -O $forward ]]; then
    fail "Refusing a GPG forward owned by another account."
fi
# An existing foreign socket or link is never replaced, even when dangling.
if [[ $(mapping) == missing && -S $forward ]]; then
    agent_version >/dev/null || fail "GPG forwarding is not responding."
    # Another Git process may have installed the same link concurrently.
    ln -sT -- "$forward" "$sock" 2>/dev/null || :
fi
case $(mapping) in
    conflict) fail "Refusing to use a foreign GPG socket." ;;
    missing) [[ ! -S $forward ]] || fail "Cannot map the forwarded GPG socket." ;;
esac
exec gpg "${gpg_args[@]}" "$@"
