#!/bin/sh
# Release packaging replaces the single version marker.
hobo_install() (
    set -eu
    umask 077
    export LC_ALL=C
    tag='@HOBO_TAG@'
    version=$tag
    from=''
    dir=$HOME/.local/bin
    dry=0 verify=0 down=0 hint=1 recover=0
    die() { printf '%s\n' "$*" >&2; exit 1; }
    while [ $# -gt 0 ]; do
        case "$1" in
            --version) version=${2:?missing version}; shift;;
            --from-version) from=${2:?missing installed version}; shift;;
            --dir) dir=${2:?missing directory}; shift;;
            --dry-run) dry=1;;
            --no-path) hint=0;;
            --allow-downgrade) down=1;;
            --verify) verify=1;;
            --recover-only) recover=1;;
            *) die "Unknown option";;
        esac
        shift
    done
    # Compare canonical SemVer without relying on GNU sort or machine integer sizes.
    compare() {
        awk -v a="$1" -v b="$2" '
        function parse(x,t, i,n){
            if(x !~ /^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/) exit 2
            sub(/^v/,"",x); sub(/-/,".",x)
            n=split(x,t,"[.]")
            for(i=1;i<=n;i++) if(t[i] ~ /^0[0-9]+$/) exit 2
            return n
        }
        function cmp(x,y, xn,yn){
            xn=x ~ /^[0-9]+$/; yn=y ~ /^[0-9]+$/
            if(xn!=yn) return xn ? -1 : 1
            if(xn && length(x)!=length(y)) return length(x)<length(y) ? -1 : 1
            return "x"x=="x"y ? 0 : ("x"x<"x"y ? -1 : 1)
        }
        BEGIN{
            p=parse(a,l); q=parse(b,r)
            for(i=1;i<=p && i<=q;i++){d=cmp(l[i],r[i]); if(d){print d;exit}}
            result = (p==q ? 0 : (p==3 || (p>q && q>3) ? 1 : -1))
            print result
        }'
    }
    case "$version$tag" in *[!a-zA-Z0-9.-]*) die 'Use a versioned Hobo release installer';; esac
    compare "$version" "$tag" >/dev/null || die 'Invalid release version'
    [ "$tag" = "$version" ] || die "Use https://github.com/hobo-rs/hobo/releases/download/$version/install.sh"
    case "$dir" in /*) ;; *) die 'Use an absolute installation directory';; esac
    arch=$(uname -m)
    case "$(uname -s)" in
        Darwin) os=macos; if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || :)" = 1 ]; then arch=arm64; fi;;
        Linux) os=linux; getconf GNU_LIBC_VERSION 2>/dev/null | grep -q '^glibc ' || die 'Linux requires glibc';;
        *) die 'Unsupported OS';;
    esac
    case "$arch" in x86_64|amd64|AMD64) cpu=x64;; arm64|aarch64) cpu=arm64;; *) die 'Unsupported CPU';; esac
    archive=hobo-$os-$cpu.tar.gz
    base=https://github.com/hobo-rs/hobo/releases/download/$tag
    binary=$dir/hobo
    receipt=$dir/.hobo-install
    printf 'Hobo %s  %s  ->  %s\n' "$tag" "$archive" "$binary" >&2
    for tool in tar mktemp awk sort; do command -v "$tool" >/dev/null || die "Missing $tool"; done
    if command -v sha256sum >/dev/null; then checksum() { sha256sum; }
    elif command -v shasum >/dev/null; then checksum() { shasum -a 256; }
    else die 'Missing SHA-256 tool'; fi
    hash() {
        sum=$(checksum < "$1") || exit 1
        sum=${sum%% *}
        case "$sum" in *[!a-f0-9]*) exit 1;; esac
        [ "${#sum}" = 64 ] || exit 1
        printf '%s\n' "$sum"
    }
    # macOS ships Perl but does not ship GNU timeout or flock.
    bounded() {
        if command -v timeout >/dev/null; then timeout -k 2 "$@"
        else
            /usr/bin/perl -e '
                my $limit = shift; my $pid = fork;
                die $! unless defined $pid;
                if (!$pid) { exec @ARGV; die $! }
                $SIG{ALRM} = sub { kill 9, $pid; waitpid $pid, 0; exit 124 };
                alarm $limit; waitpid $pid, 0; exit($? ? 1 : 0);
            ' "$@"
        fi
    }
    if [ "$verify" = 1 ] && [ -z "$from" ]; then
        command -v gh >/dev/null || die 'Standalone verification requires GitHub CLI. For updates use hobo update --verify.'
    fi
    if command -v curl >/dev/null; then transport=curl
    elif command -v wget >/dev/null; then transport=wget
    else die 'Install curl or wget'; fi
    existing=$(command -v hobo || :)
    if [ -n "$existing" ] && [ "$existing" != "$binary" ]; then
        printf 'Another hobo is on PATH at %s\n' "$existing" >&2
    fi
    txn=$dir/.hobo-transaction
    regular() { [ -f "$1" ] && [ ! -L "$1" ]; }
    clear_txn() {
        retired=$(mktemp -d "$dir/.hobo-retired.XXXXXXXX") || return 1
        mv "$txn" "$retired/txn" || return 1
        rm -f "$retired/txn/previous" "$retired/txn/receipt" "$retired/txn/next" &&
            rmdir "$retired/txn" "$retired"
    }
    restore() {
        # No paths are taken from the journal. Only accept the two recorded
        # versions, including a partially completed rollback.
        [ -d "$txn" ] && [ ! -L "$txn" ] && regular "$binary" && regular "$receipt" &&
            regular "$txn/receipt" && regular "$txn/next" || return 1
        read -r prior prior_hash < "$txn/receipt" || return 1
        read -r after after_hash < "$txn/next" || return 1
        case "$prior$after" in *[!a-zA-Z0-9.-]*) return 1;; esac
        compare "$prior" "$after" >/dev/null || return 1
        case "$prior_hash$after_hash" in *[!0-9a-f]*) return 1;; esac
        [ "${#prior_hash}" = 64 ] && [ "${#after_hash}" = 64 ] || return 1
        installed=$(cat "$receipt") || return 1
        actual=$(hash "$binary") || return 1
        [ "$installed" = "$prior $prior_hash" ] || [ "$installed" = "$after $after_hash" ] || return 1
        if [ "$actual" != "$prior_hash" ]; then
            [ "$actual" = "$after_hash" ] && regular "$txn/previous" &&
                [ "$(hash "$txn/previous")" = "$prior_hash" ] || return 1
            mv -f "$txn/previous" "$binary" || return 1
        fi
        if [ "$installed" != "$prior $prior_hash" ]; then
            saved=$(mktemp "$dir/.hobo-receipt.XXXXXXXX") || return 1
            cp -p "$txn/receipt" "$saved" && mv -f "$saved" "$receipt" || return 1
        fi
        clear_txn
    }
    if [ "$dry" = 0 ]; then
        mkdir -p "$dir"
        lock=$dir/.hobo-update.lock
        [ ! -L "$lock" ] && { [ ! -e "$lock" ] || regular "$lock"; } || die 'Unsafe update lock'
        exec 9>>"$lock"
        if command -v flock >/dev/null; then flock -n 9 || die 'Another update is in progress'
        else /usr/bin/perl -e 'flock STDIN, 6 or exit 1' <&9 || die 'Cannot lock installation; another update may be in progress'; fi
        if [ -e "$txn" ] || [ -L "$txn" ]; then
            restore || die "Unsafe interrupted update; inspect $txn"
            printf 'Recovered interrupted update\n' >&2
        fi
        [ "$recover" = 0 ] || exit 0
    fi
    [ ! -L "$binary" ] && [ ! -L "$receipt" ] || die 'Refusing symbolic links'
    old=''
    if [ -e "$binary" ] || [ -e "$receipt" ]; then
        [ -f "$binary" ] && [ -f "$receipt" ] || die 'Unmanaged installation'
        read -r old digest < "$receipt" || die 'Invalid receipt'
        [ "$(hash "$binary")" = "$digest" ] || die 'Existing binary was modified'
        case "$old" in *[!a-zA-Z0-9.-]*) die 'Invalid receipt';; esac
        order=$(compare "$old" "$tag") || die 'Invalid receipt'
        [ "$down" = 1 ] || [ "$order" != 1 ] || die 'Downgrade requires --allow-downgrade'
    fi
    [ -z "$from" ] || [ "$from" = "$old" ] || die 'Installed version changed'
    [ "$dry" = 0 ] || exit 0
    work=$(mktemp -d "$dir/.hobo.XXXXXXXX")
    rollback=0
    cleanup() {
        if [ "$rollback" = 1 ]; then
            if [ -n "$old" ]; then
                restore || { printf 'Rollback failed; inspect %s\n' "$txn" >&2; return 1; }
            else rm -f "$binary" "$receipt"; fi
        fi
        rm -rf "$work"
    }
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    download() {
        url=${2:-"$base/$1"}
        if [ "$transport" = curl ]; then
            curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 --max-time 120 "$url" -o "$work/$1"
        else
            wget --no-config --https-only --timeout=30 --tries=3 -qO "$work/$1" "$url"
        fi
    }
    download SHA256SUMS
    download "$archive"
    expected=$(awk -v n="$archive" '
        { if(length($1)!=64 || $1 !~ /^[0-9a-f]+$/ || $2 !~ /^[a-zA-Z0-9_.-]+$/ || $0!=$1"  "$2 || seen[$2]++) bad=1 }
        $2==n {d=$1}
        END {if(bad||!d) exit 1;print d}
    ' "$work/SHA256SUMS") || die 'Invalid checksum manifest'
    [ "$expected" = "$(hash "$work/$archive")" ] || die 'SHA-256 mismatch'
    if [ "$verify" = 1 ]; then
        if [ -n "$from" ]; then
            # Never run the downloaded executable to verify itself.
            proof=$(bounded 120 "$binary" __verify-archive "$tag" "$archive" "$expected") || {
                status=$?
                [ "$status" != 124 ] || die 'Release verification timed out'
                exit "$status"
            }
            [ "$proof" = verified ] || die 'Hobo did not confirm release provenance'
        else
            # Bootstrap has no trusted Hobo yet. Give gh the public bundles directly.
            download attestations.json "https://api.github.com/repos/hobo-rs/hobo/attestations/sha256:$expected" ||
                die 'Cannot download public attestations. Check the network or GitHub rate limit.'
            [ "$(wc -c < "$work/attestations.json")" -le 2097152 ] || die 'GitHub attestation response is too large.'
            if command -v jq >/dev/null; then
                jq -c '.attestations[].bundle | select(. != null)' "$work/attestations.json" > "$work/proofs.jsonl"
            elif command -v python3 >/dev/null; then
                python3 -I -c 'import json,sys
for entry in json.load(sys.stdin)["attestations"]:
    if entry.get("bundle"): print(json.dumps(entry["bundle"]))' < "$work/attestations.json" > "$work/proofs.jsonl"
            else
                die 'Standalone verification needs jq or Python 3 to read public attestations.'
            fi
            [ -s "$work/proofs.jsonl" ] || die 'No public build attestation found for this archive.'
            bounded 120 gh attestation verify "$work/$archive" --bundle "$work/proofs.jsonl" --repo hobo-rs/hobo \
                --signer-workflow hobo-rs/hobo/.github/workflows/release.yaml --source-ref "refs/tags/$tag" >&2
        fi
        [ "$expected" = "$(hash "$work/$archive")" ] || die 'Archive changed during verification'
    fi
    tar -tzf "$work/$archive" > "$work/names"
    [ "$(sort "$work/names")" = "$(printf 'LICENSE\nhobo')" ] || die 'Unexpected archive entries'
    tar -tvzf "$work/$archive" > "$work/list"
    awk 'substr($0,1,1)!="-"{exit 1} END{if(NR!=2) exit 1}' "$work/list" || die 'Only regular files are allowed'
    tar -xOzf "$work/$archive" hobo > "$work/hobo"
    chmod 755 "$work/hobo"
    check_version() {
        output=$(bounded 15 "$1" --version) && [ "$output" = "hobo ${tag#v}" ] || die 'Version check failed or timed out'
    }
    check_version "$work/hobo"
    new=$(hash "$work/hobo")
    if [ "$old" = "$tag" ]; then
        [ "$digest" = "$new" ] || die 'Release contents changed'
        printf 'Already installed\n' >&2
        exit 0
    fi
    printf '%s %s\n' "$tag" "$new" > "$work/new-receipt"
    if [ -n "$old" ]; then
        [ ! -L "$binary" ] && [ ! -L "$receipt" ] && [ "$(cat "$receipt")" = "$old $digest" ] || die 'Concurrent change'
        [ "$(hash "$binary")" = "$digest" ] || die 'Concurrent change'
        mkdir "$work/transaction"
        cp -p "$binary" "$work/transaction/previous"
        [ "$(hash "$work/transaction/previous")" = "$digest" ] || die 'Concurrent change'
        printf '%s %s\n' "$old" "$digest" > "$work/transaction/receipt"
        cp "$work/new-receipt" "$work/transaction/next"
        mv "$work/transaction" "$txn"
    else [ ! -e "$binary" ] && [ ! -L "$binary" ] || die 'Concurrent install'; fi
    rollback=1
    mv -f "$work/hobo" "$binary"
    mv -f "$work/new-receipt" "$receipt"
    check_version "$binary"
    rollback=0
    if [ -n "$old" ]; then clear_txn; fi
    if [ "$hint" = 1 ] && [ "$(command -v hobo || :)" != "$binary" ]; then
        quoted=$(printf '%s' "$dir" | sed "s/'/'\\\\''/g")
        printf "For this shell or your shell profile, use export PATH='%s':\"\$PATH\"\n" "$quoted" >&2
    fi
    printf 'Installed Hobo %s\n' "$tag" >&2
)
hobo_install "$@"
