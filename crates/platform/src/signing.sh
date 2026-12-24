# The controller supplies the fingerprint and a digest of the compiled wrapper.
fp=$3
expected=$4
wrapper=outdated git_config=mismatch home=invalid link=skipped
public=skipped secret=skipped client=
public_error=none secret_error=none
if [[ -f $base/git-gpg && -x $base/git-gpg && ! -L $base/git-gpg &&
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
if shared_dir && valid_home; then
    if select_forward inspect; then
        home=isolated
        inspect_mapping
    fi
else
    probe_agent
fi

# List the isolated ring without a selector. Empty successful output means
# missing key; a failing command cannot establish whether the key exists.
check_key() {
    local mode=$1 rows rc=0
    key_error=none
    rows=$(timeout -k 1 6 gpg "${gpg_args[@]}" --batch --lock-never --no-auto-check-trustdb \
        --trust-model always --with-colons "$mode" 2>&1) || rc=$?
    if ((rc)); then
        key_error=$(command_failure "$rc")
        if [[ $key_error == command ]] && grep -Eq '^gpg: .*([Ff]orbidden|[Pp]ermission denied)$' <<<"$rows"; then
            key_error=rejected
        fi
        return 1
    fi
    if awk -F: -v fp="$fp" -v mode="$mode" '
        $1=="pub" || $1=="sec" {primary=1; match_key=0; signer=0}
        ($1=="sec" || $1=="ssb") && $2 !~ /^[redi]$/ &&
            $12 ~ /s/ && $12 !~ /D/ && $15 != "#" {signer=1}
        primary && $1=="fpr" {match_key=($10==fp); primary=0}
        match_key && (mode=="--list-keys" || signer) {ok=1}
        END {exit !ok}' <<<"$rows"; then
        return 0
    fi
    key_error=missing
    return 1
}

if [[ $home == isolated && $link != conflict && $link != unsafe ]]; then
    client=$(gpg --no-options --version 2>/dev/null | awk 'NR==1 {print $NF}')
    if [[ ! -f $ring || -L $ring ]]; then
        public=failed public_error=missing
    elif check_key --list-keys; then
        public=verified
        if [[ $agent == verified && $link == linked ]]; then
            if check_key --list-secret-keys; then
                secret=verified
            else
                secret=failed secret_error=$key_error
            fi
        fi
    else
        public=failed public_error=$key_error
    fi
fi

# Named, NUL-terminated fields avoid positional dependencies on proxy checks.
printf '%s\0' "wrapper=$wrapper" "git_config=$git_config" "home=$home" "source=$source_kind" \
    "socket=$socket" "agent=$agent" "mapping=$link" "public_key=$public" "signing_key=$secret" \
    "client_version=$client" "agent_version=$version" "default_keyboxd=$default_keyboxd" \
    "agent_error=$agent_error" "public_key_error=$public_error" "signing_key_error=$secret_error"
