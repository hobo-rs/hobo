set -eu
dir=$1
test -O "$dir" && test -d "$dir" && test ! -L "$dir" || exit 1
test -S "$dir/forward" || exit 1
sock=
cleanup(){
  if [[ -n $sock && -L $sock && $(readlink "$sock") == "$dir/forward" ]]; then
    unlink "$sock" 2>/dev/null || :
    gpgconf --remove-socketdir 2>/dev/null || :
  fi
  rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 130' HUP TERM
umask 077
export GNUPGHOME="$dir/gnupg"
mkdir "$GNUPGHOME"
echo no-autostart > "$GNUPGHOME/gpg.conf"
gpgconf --create-socketdir 2>/dev/null || :
sock=$(gpgconf --list-dirs agent-socket)
case "$sock" in
  "$GNUPGHOME"/S.gpg-agent|*/gnupg/d.*/S.gpg-agent) ;;
  *) echo "No isolated GPG socket available" >&2; exit 1 ;;
esac
ln -s "$dir/forward" "$sock"
# HOBO_CHECK
if [ ! -f "$HOME/.config/hobo/signing.gpg" ]; then
  echo 'No managed signing key. Deploy a signing profile before signing.' >&2
fi
"${SHELL:-/bin/bash}" -i
