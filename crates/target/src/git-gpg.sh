# Git verification needs only the managed public keyring.
fail() { echo "hobo: $1" >&2; exit 1; }
shared_dir && valid_home || fail "Invalid Hobo GPG home. Check hobo doctor."
[[ -f $ring && ! -L $ring ]] || fail "Missing Hobo public keyring."
for arg in "$@"; do
    case "$arg" in
        --verify|--verify-files|--list-keys|--list-public-keys)
            exec gpg "${gpg_args[@]}" "$@" ;;
        --) break ;;
    esac
done
select_forward repair || fail "Cannot select an isolated GPG home ($source_kind). Check hobo doctor."
[[ $socket == present ]] || fail "GPG forward is $socket. Check hobo doctor."
[[ $agent == verified ]] || fail "GPG forwarding failed ($agent_error). Check hobo doctor."
ensure_mapping || fail "Cannot map the forwarded GPG socket ($link). Check hobo doctor."
exec gpg "${gpg_args[@]}" "$@"
