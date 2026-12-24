# Hobo

**English** · [简体中文](README_CN.md) · [Releases](https://github.com/hobo-rs/hobo/releases) · [Issues](https://github.com/hobo-rs/hobo/issues)

**Set up Git, SSH, GPG and a proxy on remote Linux machines without copying private keys to them.**

Install the Hobo CLI on your computer, point it at an existing SSH alias and review the changes before deploying. Then connect to pull code and sign commits. The server needs no permanent Hobo installation.

## Features

- 🪪 **Git identity** — Reuse your name, email, default branch and signing key fingerprint across servers.
- 🔑 **SSH and GPG forwarding** — Authenticate with Git hosts and sign commits and tags through your local agents.
- 🌐 **Proxy tunnels** — Share a local HTTP, HTTPS or SOCKS5 proxy over SSH with automatic reconnection.
- 🔍 **Change previews** — See which files will change and spot conflicts before applying anything.
- 🔐 **Encrypted sync** — Share a profile between trusted computers using a private GitHub repository or a local file.
- ↩️ **Restore** — Undo Hobo’s changes while keeping unrelated edits.

## Install

Hobo runs on Windows, macOS and Linux (glibc) on x64 and ARM64. The installers select the right archive and verify its SHA-256 checksum. Run `hobo --version` after installation to check the result. You can also download a binary from [GitHub Releases](https://github.com/hobo-rs/hobo/releases/latest).

### macOS and Linux

```sh
curl -fsSL https://github.com/hobo-rs/hobo/releases/latest/download/install.sh | sh
```

The installer puts `hobo` in `~/.local/bin`. If that directory is missing from `PATH`, follow the printed instructions.

### Windows PowerShell

```powershell
irm https://github.com/hobo-rs/hobo/releases/latest/download/install.ps1 | iex
```

The command above adds `%LOCALAPPDATA%\Hobo\bin` to both your user `PATH` and the current PowerShell session. You can run `hobo --version` right away. If you use the v0.1.0 installer, open a new terminal first.

## Update Hobo

```sh
hobo update --check
hobo update
hobo update --verify
hobo update --version v0.1.3
```

`--check` looks up the latest stable GitHub release. Run `hobo update` to review the version and installation directory before confirming. Use `--version` for a specific release, including prereleases. Downgrading also requires `--allow-downgrade`. For unattended updates use `hobo update --yes --json`.

`hobo update --verify` fetches public GitHub attestations anonymously and uses embedded Sigstore trust roots to verify the signature, certificate and transparency log locally. It checks the repository, release workflow, tag, archive name and SHA-256. No GitHub login or `gh` installation is needed. For an already installed version this still downloads and verifies the archive and compares the executable digest without reinstalling. Rate limits, missing attestations or verification errors stop the update. Retry later if rate limited. JSON reports the outcome in `outcome`, the starting version in `current`, the resulting version in `installed`, and whether provenance was verified in `verified`.

Updates require an installation managed by the official installer. Hobo uses its embedded installer to verify the `.hobo-install` receipt, SHA-256 checksums, archive contents and executable version. A failed post-install check rolls back the binary and receipt. Updates leave PATH, identity data, remote settings and running services alone.

The standalone installer and self-update share an installation lock. Version checks time out after 15 seconds and provenance verification after 120 seconds. If replacement was interrupted, the next update checks the backups and digests in `.hobo-transaction`. Rerun the command after recovery. Unexpected files stop recovery and leave the backups for inspection. `--check` skips recovery. On Windows, later installations or updates retry cleanup of old executables still held by services after checking their digests.

For older versions without `update` or manual installations, use the installation instructions above and keep unmanaged files separate. For first-time installation, the standalone scripts' optional `-Verify` (Windows) or `--verify` (Unix) uses GitHub CLI to verify public bundles without signing in. The Unix script also needs `jq` or Python 3.

After successful interactive commands, Hobo checks GitHub in the background at most once every 24 hours. It shows a notice once per new version on a subsequent command, even after more than 24 hours, and never installs automatically. Check state lives in `~/.hobo/update.json` or under `HOBO_HOME`. CI, non-interactive runs, `--json`, `--quiet`, `--no-input`, service and daemon commands skip background checks. Set `HOBO_NO_UPDATE_CHECK=1` to opt out. Manual updates still work.

## Set up your first server

Run these commands **on your computer**. Replace `dev` with a trusted SSH alias whose host key you have verified. Check that `ssh dev` works without a password prompt.

- **Local computer** — Git with global `user.name` and `user.email`, plus OpenSSH. If you set `user.signingkey`, use the full OpenPGP fingerprint and install GnuPG.
- **Remote server** — Linux x64 or ARM64 with Bash, Git, awk and GNU coreutils. Signing also requires GnuPG. Hobo runs a temporary helper under your remote home directory, so it must allow execution.

### 1. Collect your settings and preview changes

If you want to [share a local proxy](#share-a-local-proxy), replace `hobo add dev` below with `hobo add dev --proxy 17897`. Choose a free port on the server.

```sh
hobo collect
hobo add dev
hobo diff dev
```

`collect` reads your Git settings and public keys. `add` checks the SSH connection and registers the server locally. Review the files and key fingerprints in the preview.

### 2. Apply and verify

```sh
hobo deploy dev --apply
hobo diff dev
```

Approve signing if prompted. A second preview should show **No changes**. Run `hobo status --live` to check all registered servers.

### 3. Connect and sign

Run `hobo connect dev` to choose what to forward. If you configured both SSH and GPG keys, you can request both directly.

```sh
hobo connect dev --agent --gpg
```

Git can now authenticate over SSH and sign commits and tags through your computer. On Windows, install Git for Windows for forwarding. On macOS and Linux, load your SSH key into your agent first.

> [!IMPORTANT]
> A remote process can request authentication or signatures while forwarding is active. Only forward to trusted servers. Use `hobo connect dev --no-forward` for a plain shell.

To test signing, run `hobo test dev` locally. With your approval, Hobo creates a temporary repository on the server, signs and verifies a commit and a tag, then removes the repository. It never pushes the test commit.

### Sign from ordinary SSH, VS Code and AI workspaces

After upgrading, preview with `hobo deploy dev` and update the remote Git wrapper with `hobo deploy dev --apply`. Existing tools running as the same remote user can sign without shell startup changes or an exported `GNUPGHOME`.

- If an SSH tool already forwards your GPG extra socket to `~/.ssh/dev-gpg.sock` on the server, Git prefers that route. The external tool handles SSH reconnects.
- Alternatively, keep one `hobo connect dev --gpg` session open. Each interactive session uses its own agent. Other processes can use the sole active session when the external socket is absent. With multiple candidates, sign inside the intended session.
- Hobo isolates Git signing in `~/.config/hobo/gnupg` and recreates missing socket links on demand. It refuses to replace an existing socket or conflicting link. After all forwards close, verification still works and signing requires a new grant.

Verification uses the managed public keyring without selecting an agent. If the OS confirms that a leftover external socket has no endpoint, Hobo can use the sole active grant. A timeout or refusal stops signing to prevent switching controllers. Hobo cleans up its own stale registrations and leaves the external socket in place.

`hobo doctor dev` inspects the ordinary remote Git configuration, forwarding source, agent response, socket mapping and key fingerprints. The link may be missing before first use. Git creates it on the next invocation with a working forward. This check neither starts an agent nor signs data. It cannot see overrides in a particular IDE process or repository. Add `--check-agents` for a separate temporary forwarding test.

## Share a local proxy

Deployment sets the proxy environment variables in the server’s `~/.bashrc`. Start the tunnel on your computer before using those settings in a new Bash session.

For a server registered with `--proxy 17897`, this example connects **remote `127.0.0.1:17897`** to **local `127.0.0.1:7897`**. Replace `7897` with your proxy’s HTTP port, such as the mixed port in Clash.

```sh
hobo proxy --check
hobo service start dev --local-port 7897
hobo doctor dev --check-proxy
```

The background service keeps the tunnel running after you close the terminal and reconnects when the network returns. Keep your computer and proxy online. The last command uses `curl` on the server to check HTTPS access to GitHub.

Stop the tunnel with `hobo service stop dev`. For automatic startup at login, preview `hobo service install dev --local-port 7897` and repeat with `--apply`.

## Sync between computers

Create a dedicated **private** GitHub repository and replace `owner/hobo-vault` with its name. Hobo encrypts your profile locally. The default profile contains settings, public keys and registered machines. Private key backups require explicit opt-in.

| Where | Command |
| --- | --- |
| First computer, once | `hobo init gh:owner/hobo-vault --create` |
| Another trusted computer, once | `hobo init gh:owner/hobo-vault` |
| Computer with updated settings | `hobo collect` then `hobo push` |
| Computer receiving updates | `hobo pull` |

Enter the GitHub token and vault password when prompted. Limit the token to that repository with **Contents** read and write access for uploads. Keep a separate recovery copy. A lost vault password cannot be reset.

## Update or restore servers

`push` and `pull` sync your local profile between computers. To change servers, preview one of the following commands and repeat it with `--apply` after review.

| Command | What it does |
| --- | --- |
| `hobo sync --all` | Update all active servers from the local profile. |
| `hobo clean dev` | Remove Hobo-managed entries and files. |
| `hobo restore dev` | Restore the original state of managed settings. |
| `hobo remove dev` | Clean up the server and forget its registration. |

Close forwarded sessions and stop the proxy service before cleanup. If removal is pending because the server is offline, retry when it is reachable. Access may still be active. After `clean` or `restore`, run `hobo deploy dev --apply` to resume syncing.

Run `hobo --help` to explore commands or `hobo <command> --help` for details.

## License

[MIT](LICENSE)
