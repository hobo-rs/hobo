#!/bin/bash
# Shared by the embedded Git wrapper, read-only probe and session lifecycle.
set -eu
umask 077
base="$HOME/.config/hobo"
shared="$base/gnupg"
ring="$base/signing.gpg"
forward="$HOME/.ssh/dev-gpg.sock"
source_kind=external
socket=missing agent=skipped version= agent_error=none
export GNUPGHOME="$shared"
gpg_args=(--no-options --no-autostart --no-default-keyring --keyring "$ring")

private_dir() {
    [[ -d $1 && ! -L $1 && -O $1 && $(stat -c %a -- "$1") == 700 ]]
}

shared_dir() {
    [[ ! -L $HOME/.config && ! -L $base ]] && private_dir "$shared"
}

valid_home() {
    [[ -f $GNUPGHOME/common.conf && ! -L $GNUPGHOME/common.conf && ! -s $GNUPGHOME/common.conf &&
       -f $GNUPGHOME/gpg.conf && ! -L $GNUPGHOME/gpg.conf && $(<"$GNUPGHOME/gpg.conf") == no-autostart ]]
}

session_dir() {
    [[ $1 =~ ^/tmp/hobo\.[a-zA-Z0-9]{12}$ ]] && private_dir "$1"
}

# Only an exact, owned registration can be removed. Never follow a dangling
# registration into /tmp to clean up another process's directory.
registered() {
    [[ -L $1 && $(readlink -- "$1") == "$2" && $(stat -c %u -- "$1") == "$UID" ]]
}

# A filesystem socket without a kernel endpoint is stale. When /proc is
# unavailable or the endpoint is a symlink, require an actual agent response.
stale_socket() {
    [[ -S $1 && ! -L $1 && -O $1 && -r /proc/net/unix ]] &&
        awk -v path="$1" 'NR==1 {header=($1=="Num")} $8==path {found=1}
            END {exit !(header && !found)}' /proc/net/unix
}

command_failure() {
    case "$1" in
        124|137) echo timeout ;;
        126|127) echo dependency ;;
        *) echo command ;;
    esac
}

probe_agent() {
    local reply rc=0
    agent=skipped socket=missing version= agent_error=none
    if [[ ! -S $forward || ! -O $forward ]]; then
        if [[ -e $forward || -L $forward ]]; then socket=invalid; fi
        return 0
    fi
    socket=present
    agent=failed
    reply=$(timeout -k 1 5 gpg-connect-agent --no-autostart --raw-socket "$forward" 'GETINFO version' /bye 2>/dev/null) || rc=$?
    if [[ $reply == ERR\ * ]]; then
        agent_error=rejected
    elif ((rc)); then
        agent_error=$(command_failure "$rc")
        if [[ $agent_error == command ]]; then agent_error=unreachable; fi
    elif [[ $reply =~ ^D\ ([a-zA-Z0-9.+_-]+)$'\n'OK$ ]]; then
        version=${BASH_REMATCH[1]}
        agent=verified
    else
        agent_error=protocol
    fi
}

# Never erase a directory or the forwarded socket during recovery. The
# registry contains only links with an exact, account-owned target name.
scan_grants() {
    local mode=$1 entry candidate
    grants=()
    for entry in "$shared"/hobo.*; do
        candidate="/tmp/${entry##*/}"
        [[ $candidate =~ ^/tmp/hobo\.[a-zA-Z0-9]{12}$ ]] && registered "$entry" "$candidate" || continue
        if [[ -e $candidate || -L $candidate ]]; then
            session_dir "$candidate" || continue
            if [[ -e $candidate/forward || -L $candidate/forward ]]; then
                [[ -S $candidate/forward && -O $candidate/forward ]] || continue
                if ! stale_socket "$candidate/forward"; then
                    grants+=("$candidate")
                    continue
                fi
            fi
        fi
        if [[ $mode == repair ]] && registered "$entry" "$candidate"; then
            unlink -- "$entry" 2>/dev/null || :
        fi
    done
}

select_forward() {
    local mode=$1 selected
    if [[ -n ${HOBO_GPG_SESSION:-} ]]; then
        # A pinned shell must never switch controllers.
        selected=$HOBO_GPG_SESSION
        session_dir "$selected" || return 1
    else
        probe_agent
        # A timeout or refusal on a live route never authorizes switching.
        if [[ $socket != missing ]]; then
            [[ $agent_error == unreachable ]] && stale_socket "$forward" || return 0
        fi
        scan_grants "$mode"
        case ${#grants[@]} in
            0) return 0 ;;
            1) selected=${grants[0]} ;;
            *) source_kind=ambiguous; return 1 ;;
        esac
    fi
    source_kind=session
    GNUPGHOME="$selected/gnupg"
    forward="$selected/forward"
    private_dir "$GNUPGHOME" && valid_home || return 1
    probe_agent
}

socket_path() {
    local path
    path=$(gpgconf --list-dirs agent-socket) || return 1
    [[ $path == "$GNUPGHOME/S.gpg-agent" ||
       $path =~ ^/run/(user/$UID/gnupg|gnupg/user/$UID)/d\.[a-z0-9]+/S\.gpg-agent$ ]] &&
        private_dir "${path%/*}" || return 1
    sock=$path
}

inspect_mapping() {
    if ! socket_path; then
        link=unsafe
    elif [[ -L $sock && $(readlink -- "$sock") == "$forward" ]]; then
        link=linked
    elif [[ -e $sock || -L $sock ]]; then
        link=conflict
    else
        link=missing
    fi
}

ensure_mapping() {
    inspect_mapping
    if [[ $link == missing ]]; then
        # Creating the directory may change GnuPG's socket path.
        gpgconf --create-socketdir 2>/dev/null || :
        inspect_mapping
        if [[ $link == missing ]]; then
            ln -sT -- "$forward" "$sock" 2>/dev/null || :
            inspect_mapping
        fi
    fi
    [[ $link == linked ]]
}

remove_mapping() {
    inspect_mapping
    if [[ $link == linked ]] && registered "$sock" "$forward"; then
        unlink -- "$sock" 2>/dev/null || return 0
        gpgconf --remove-socketdir 2>/dev/null || :
    fi
}
