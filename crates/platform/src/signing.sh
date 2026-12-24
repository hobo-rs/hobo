# Inserted before mutation in the Git wrapper, with profile fingerprint and
# expected wrapper checksum from the controller. Never run a deployed script.
fp=$3
expected=$4
wrapper=outdated git_config=mismatch home=invalid socket=missing agent=skipped
link=skipped public=skipped secret=skipped version= client=
if [[ -x $base/git-gpg && ! -L $base/git-gpg &&
      $(sha256sum < "$base/git-gpg") == "$expected  -" ]]; then
    wrapper=current
fi
if [[ $(git config --get gpg.openpgp.program) == "$base/git-gpg" &&
      $(git config --get gpg.format) == openpgp &&
      $(git config --get user.signingkey) == "$fp" &&
      $(git config --type=bool --get commit.gpgsign) == true &&
      $(git config --type=bool --get tag.gpgsign) == true ]]; then
    git_config=verified
fi
if select_home; then
    home=isolated
    if socket_path; then link=$(mapping); else link=unsafe; fi
fi
if [[ -S $forward && -O $forward ]]; then
    socket=present
    if version=$(agent_version); then agent=verified; else agent=failed; fi
elif [[ -e $forward || -L $forward ]]; then
    socket=invalid
fi
# No trust database creation, keyring locking, signing or automatic agent start.
has_key() {
    (
        set -o pipefail
        timeout 6 gpg "${gpg_args[@]}" --batch --lock-never --no-auto-check-trustdb \
            --trust-model always --with-colons "$1" "$fp" 2>/dev/null |
            awk -F: -v fp="$fp" -v mode="$1" '
                $1=="fpr" && $10==fp {matched=1}
                ($1=="sec" || $1=="ssb") && $2 !~ /^[redi]$/ &&
                    $12 ~ /s/ && $12 !~ /D/ && $15 != "#" {signer=1}
                END {exit !(matched && (mode=="--list-keys" || signer))}'
    )
}
if [[ $home == isolated && $link != conflict && $link != unsafe ]]; then
    client=$(gpg --no-options --version | awk 'NR==1 {print $NF}')
    public=failed
    if [[ -f $ring && ! -L $ring ]] && has_key --list-keys; then
        public=verified
        if [[ $agent == verified && $link == linked ]]; then
            secret=failed
            if has_key --list-secret-keys; then secret=verified; fi
        fi
    fi
fi
printf '%s\0' "$wrapper" "$git_config" "$home" "$source_kind" "$socket" "$agent" \
    "$link" "$public" "$secret" "$client" "$version" "$default_keyboxd"
exit 0
