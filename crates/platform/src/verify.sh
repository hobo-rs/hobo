# Runs inside the same isolated session as connect, never an interactive shell.
set -eu
export LC_ALL=C
ssh_fp=$2 gpg_fp=$3 mode=$4
auth=skipped gpg=skipped commit=skipped tag=skipped github=skipped
if [[ $ssh_fp != - ]]; then
    auth=failed
    if [[ -S ${SSH_AUTH_SOCK:-} ]] &&
        timeout 8 ssh-add -E sha256 -l 2>/dev/null | awk -v fp="$ssh_fp" '$2==fp {ok=1} END {exit !ok}'; then
        auth=verified
    fi
fi
if [[ $gpg_fp != - ]]; then
    gpg=failed
    if timeout 8 gpg-connect-agent --no-autostart NOP /bye 2>/dev/null | grep -qx OK; then
        gpg=verified
    fi
fi
check_github() {
    # Restrict authentication to the selected agent key. No fallback to server credentials.
    local pub reply status
    while read -r pub; do
        if ssh-keygen -E sha256 -lf - <<<"$pub" | awk -v fp="$ssh_fp" '$2==fp {ok=1} END {exit !ok}'; then
            printf '%s\n' "$pub" > "$dir/check.pub"
            status=0
            reply=$(timeout 15 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
                -o UpdateHostKeys=no -o IdentitiesOnly=yes -o ForwardAgent=no -o ClearAllForwardings=yes \
                -i "$dir/check.pub" -T git@github.com 2>&1) || status=$?
            [[ $status == 1 && $reply == *"successfully authenticated"* ]]
            return
        fi
    done < <(timeout 8 ssh-add -L 2>/dev/null)
    return 1
}
if [[ $mode == github && $auth == verified ]]; then
    github=failed
    if check_github; then github=verified; fi
fi
git_test() {
    timeout 90 git -c core.hooksPath=/dev/null -c gc.auto=0 "$@"
}
verify() {
    local log
    log=$(git_test "$1" --raw "$2" 2>&1) || return 1
    awk -v fp="$gpg_fp" '$1=="[GNUPG:]" && $2=="VALIDSIG" && ($3==fp || $NF==fp) {valid=1} END {exit !valid}' <<<"$log"
}
if [[ $mode != agents && $gpg == verified ]]; then
    commit=failed
    if cd "$dir" && git_test init -q --template= repo && cd repo &&
        [[ $(git_test config --get gpg.openpgp.program) == "$HOME/.config/hobo/git-gpg" ]] &&
        [[ $(git_test config --get user.signingkey) == "$gpg_fp" ]] &&
        git_test commit --allow-empty -qm "test: automatic signing" && verify verify-commit HEAD; then
        commit=verified
        tag=failed
        if git_test tag -m "test signing" hobo-test && verify verify-tag hobo-test; then tag=verified; fi
    fi
    cd /
fi
printf '%s\n' "$auth" "$gpg" "$github" "$commit" "$tag"
