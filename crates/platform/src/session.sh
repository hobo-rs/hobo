dir=$1
session_dir "$dir" || exit 1
forward="$dir/forward"
export HOBO_GPG_SESSION="$dir" GNUPGHOME="$dir/gnupg"
grant=
cleanup(){
    if [[ -n $grant ]] && shared_dir && registered "$grant" "$dir"; then
        unlink -- "$grant" 2>/dev/null || :
    fi
    if private_dir "$GNUPGHOME"; then remove_mapping; fi
    rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 130' HUP TERM
mkdir "$GNUPGHOME"
: > "$GNUPGHOME/common.conf"
echo no-autostart > "$GNUPGHOME/gpg.conf"
[[ -S $forward && -O $forward ]] && ensure_mapping || {
    echo "No isolated GPG socket available" >&2
    exit 1
}
