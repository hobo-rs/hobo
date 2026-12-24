# Only interactive sessions publish a grant. Tests and probes stay private.
probe_agent
if [[ $agent != verified ]]; then
    echo "Forwarded GPG agent did not respond ($agent_error). Check the local extra socket." >&2
    exit 1
fi
if shared_dir && [[ -f $shared/gpg.conf && -f $shared/common.conf ]]; then
    scan_grants repair
    ln -sT -- "$dir" "$shared/${dir##*/}"
    grant="$shared/${dir##*/}"
fi
if [[ ! -f $ring ]]; then
    echo 'No managed signing key. Deploy a signing profile before signing.' >&2
fi
"${SHELL:-/bin/bash}" -i
