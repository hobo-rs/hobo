set -eu
dir=$1
test -O "$dir" && test -d "$dir" && test ! -L "$dir" || exit 1
test -S "$dir/forward" || exit 1
sock=
grant=
cleanup(){
  if [[ -n $grant && -L $grant && $(readlink "$grant") == "$dir" ]]; then
    unlink "$grant" 2>/dev/null || :
  fi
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
export HOBO_GPG_SESSION="$dir"
mkdir "$GNUPGHOME"
: > "$GNUPGHOME/common.conf"
echo no-autostart > "$GNUPGHOME/gpg.conf"
gpgconf --create-socketdir 2>/dev/null || :
sock=$(gpgconf --list-dirs agent-socket)
case "$sock" in
  "$GNUPGHOME"/S.gpg-agent|*/gnupg/d.*/S.gpg-agent) ;;
  *) echo "No isolated GPG socket available" >&2; exit 1 ;;
esac
ln -sT "$dir/forward" "$sock"
# HOBO_CHECK
if ! timeout 5 gpg-connect-agent --no-autostart --raw-socket "$dir/forward" NOP /bye 2>/dev/null | grep -qx OK; then
  echo 'Forwarded GPG agent did not respond. Check the local extra socket.' >&2
  exit 1
fi
# Publish only interactive grants for other processes under this account.
# This runs after the check-only script's exit, never during doctor or test.
shared="$HOME/.config/hobo/gnupg"
if [[ ! -L $HOME/.config && ! -L $HOME/.config/hobo &&
      -d $shared && ! -L $shared && -O $shared && $(stat -c %a "$shared") == 700 &&
      -f $shared/gpg.conf && -f $shared/common.conf ]]; then
  grant="$shared/${dir##*/}"
  ln -sT -- "$dir" "$grant"
fi
if [ ! -f "$HOME/.config/hobo/signing.gpg" ]; then
  echo 'No managed signing key. Deploy a signing profile before signing.' >&2
fi
"${SHELL:-/bin/bash}" -i
