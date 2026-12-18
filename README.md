# Hobo

Portable development identity for SSH-accessible Linux machines. **Early development.** The [design documents](https://github.com/hobo-rs/design-docs) describe the intended product. Use a disposable target first.

## Develop

Build a complete controller with stable Rust, Cargo and rustup. From the workspace root run:

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo xtask build --release
cargo test --workspace --locked
```

`cargo xtask build` builds both static Linux helpers with rust-lld and embeds them in the native CLI. Add `--release` for an optimized controller. A plain `cargo build` is for development only and omits the remote deployment helpers. Linux local setup links the same Rust implementation directly.

On Linux, run `cargo build --locked --bin hobo-target` and `bash tests/target.sh` for disposable account tests (requires jq, Git, OpenSSH and GnuPG). The loopback SSH suite runs only in Linux CI. Run `cargo xtask install-test target/release/hobo` (append `.exe` on Windows) to test the installer offline without changing PATH. The root installers are templates. Release packaging pins each copy to its exact tag. Until a release is published, build from source.

## First deployment

Use a trusted SSH alias with a verified host key and working non-interactive authentication. The controller needs Git and OpenSSH. Linux x64 and ARM64 targets need Git, Bash, awk, standard GNU coreutils and, for signing, GnuPG. No remote Hobo install is required. For planning, applying and restoring, the controller sends the matching helper over the authenticated SSH connection. A private temporary directory under the target home must allow execution. The bootstrap checks SHA-256 before running the helper and removes it on exit. Even a preview transfers the helper, but writes no managed configuration.

```sh
hobo collect
hobo add dev --proxy 17897
hobo doctor dev
hobo diff dev
hobo deploy dev --apply --accept-signing
hobo sync --all
hobo restore dev
```

The profile under `~/.hobo` (override with `HOBO_HOME`) contains public identity data and machine aliases. Keep it private. Collection reads global Git identity, the public signing key and an optional SSH public key. Use `collect --ssh-public FILE.pub` to override the default Ed25519 public key. Use `add --login-key` to include that key in deployments. Review the fingerprint before adding `--authorize`. Removal of previously managed login access requires `--alternate-login` after checking another route.

Target writes require `--apply`. Interactive sessions show the plan and ask separately before changing login or signing access. Automation requires `--accept-signing` for signing changes and `--authorize` for login changes. Run the same command without these options first to preview. `clean` removes managed blocks, `restore` also removes an empty authorized_keys file originally created by Hobo. Both preserve unrelated manual edits and stop on conflicts. `remove` cleans before deleting the local registration. `export dev -o bundle.json` creates a public-only bundle for `hobo setup bundle.json` on Linux. Use `--json` for scripts.

The proxy option writes Bash HTTP proxy settings pointing at the selected loopback port. Start a separate supervisor only on machines with a free port. Do not forward credentials to an untrusted host.

## Proxy and session access

Cleanup pauses synchronization until an explicit `deploy --apply`. A failed `remove --apply` leaves a pending entry in `status`. Retry removal when online. Never assume a pending entry has revoked access. Stop any supervisor before cleanup.

Before deployment, Hobo checks unmanaged keys in `.gitconfig` and looks for SSH_AUTH_SOCK and GNUPGHOME assignments in common Bash and Zsh startup files. The scan is static. Includes, computed expressions and system-wide files may need manual review. A conflicting preview shows names and locations without printing values. Fix the source first, or explicitly keep both settings in the prompt (`--accept-conflicts` in automation). Overlapping lines remain untouched and can still affect the session.

When rotating a managed login key, deploy the replacement with `--apply --authorize`. Both keys remain usable. Verify a separate connection using the new key, preview retirement with `deploy dev --alternate-login`, then repeat with `--apply --authorize`. Previously installed or restricted keys outside the managed block remain untouched.

`hobo proxy` and `collect` list unauthenticated loopback proxies from environment variables and Windows Internet Settings. Local ports stay on the controller. `hobo proxy --check` and `hobo daemon dev --auto` verify the selected candidate with an HTTPS HEAD request to github.com. Multiple candidates require selection or an explicit port. HTTP CONNECT is the default. Use `add dev --proxy 17897 --proxy-kind socks5` for SOCKS5 with proxy-side DNS or `--proxy-kind https` for a TLS proxy with a locally trusted certificate for 127.0.0.1. All remote HTTPS connectivity checks require curl. Applications must support the selected scheme.

```sh
hobo daemon dev --local-port 7897
# In a second terminal, only for a trusted destination
hobo connect dev
```

The foreground supervisor accepts multiple aliases and retries SSH independently, even after closing interactive shells. Ctrl+C stops it. Use a dedicated SSH alias without existing forwarding rules, with GatewayPorts disabled on the server. The remote guard checks Linux /proc/net and closes the session if a listener is not loopback-only or belongs to another UID.

```sh
hobo service start dev --local-port 7897
hobo doctor dev --check-proxy
hobo service stop dev
hobo service install dev --local-port 7897  # preview, then repeat with --apply
hobo service uninstall dev                 # preview, then repeat with --apply
```

`service start` runs independently until stopped. Check actual HTTPS connectivity to github.com with `doctor --check-proxy`. Optional login startup uses the default profile, a stable executable location, and a Windows Startup shortcut, Linux user systemd unit, or macOS LaunchAgent. Registration takes effect at the next login. Stop and unregister before moving the executable. `remove --apply` stops supervision and unregisters an unchanged Hobo login entry on this controller, even when the target is offline. A modified entry is preserved and removal stays pending. Startup never enables agent forwarding.

The session menu defaults to a shell without forwarding. Use `--no-forward`, `--agent`, `--gpg` or `--agent --gpg` to skip the menu. The destination can request authentication or signatures during the session. Use only trusted targets and optionally limit the session with `--ttl 3600`. The GPG option discovers the restricted extra socket with gpgconf or accepts its explicit Unix path.

On Windows, run directly in PowerShell. With forwarding selected, Hobo uses Git for Windows in Program Files or the local Programs directory. For SSH it starts a temporary agent, loads the key matching the profile's public key from `.ssh` or `.ssh/hobo`, checks its fingerprint and stops the agent on session exit. On Unix, load the needed keys into your existing SSH agent. Pass `--ssh PATH` to manage the SSH binary and agent yourself.

### Check a trusted target

```sh
hobo doctor dev --check-proxy --check-agents
hobo test dev
```

Plain `doctor` does not forward agents. `--check-agents` grants a fresh, short-lived session. It checks for the expected public key with ssh-add and asks the restricted GPG agent to respond without signing. Agent availability alone cannot establish whether signing is unlocked.

`test` needs both profile keys and a deployed signing configuration. After approval it opens its own forwarding session, creates a temporary repository without hooks, makes an empty commit and annotated tag without forcing signatures, and verifies both against the configured GPG fingerprint. Unlock the local key if prompted. A valid signature can coexist with unknown owner trust in the temporary keyring. Hobo leaves your trust settings unchanged. The repository is removed on exit. No push occurs.

Select the GitHub check or add `--github` to authenticate to github.com from the target. This requires a previously verified host key and uses the selected agent identity. For unattended use, `hobo test dev --approve --json` explicitly authorizes forwarding and test signatures. Add `--github` only when that external authentication is intended.

`status` reports local supervision and whether Hobo is holding SSH or GPG forwarding sessions. It cannot infer whether a key is unlocked. `status --live` also checks the target, remote TCP listeners and pending changes. Only `doctor dev --check-proxy` tests an HTTPS request. Use `--verbose` for expanded machine and sync results.

## Controller sync

`hobo add dev --share-route` records only the resolved direct SSH hostname, user and port for this alias. On a second controller, review the destination before approving a new local SSH entry. Hobo skips conflicting rules, custom commands and jump hosts. Configure those locally. Verify host fingerprints independently before first use. No SSH config file, key paths, agent settings or executable SSH directives travel in this route.

Run `hobo init` without a source for guided setup. Arrow keys choose among local keys and password storage options. Approvals default to Cancel. Use `--plain` for numbered choices, `--no-motion` for static progress and `--json` for noninteractive output.

By default, `add`, `doctor` and `diff` summarize the target, highlight problems and suggest the next command when possible. A preview marks files with `+` for additions, `~` for edits and `-` for removals. Use `--verbose` for the full diagnostic fields and stage timings, or `--no-progress` to hide waiting indicators.

Use a dedicated private GitHub repository. Run `hobo init gh:owner/repo --create` once, then `hobo init gh:owner/repo` on another trusted controller. Use `hobo push` and `hobo pull` explicitly. For offline use, replace the repository with `file:/absolute/path/identity.age` (Windows example `file:C:\Private\identity.age`). Select a fresh path in a private directory.

- The CLI prompts for the GitHub token at runtime. Limit it to Contents access for the selected repository. The master password is independent. Select system credential storage only on trusted devices. Process-only and always-ask retain nothing after exit. `hobo lock` forgets saved credentials; it cannot retract restored keys.
- The default payload is the profile. Only include your own backup files explicitly with `init ... --create` or `push` and `--ssh-backup FILE` or `--gpg-backup FILE`. Existing backups are carried forward unless rotating. Hobo checks the OpenSSH public component and the primary fingerprint of a single armored GPG secret key against the profile. Hardware-backed secrets may be non-exportable.
- On another trusted controller, `init` or `pull` offers separate approvals for restoring a key under `~/.ssh/hobo`, verifying it with ssh-keygen and adding it to the agent, importing into GnuPG, and applying global Git fields. Review fingerprints before approval. These operations are independent. Cancelling a later step leaves already approved changes in place. Existing SSH keys are never replaced. Use a private home directory and check inherited permissions on Windows. Use `recover NEW_DIRECTORY` for separate offline recovery. Protect that directory. A compromised authorized controller can use the same credentials.
- `passwd` re-encrypts the latest snapshot. Old ciphertext remains decryptable with the old password in Git history. Keep independent recovery copies. Do not rely on this development build as your only backup.

## Maintainer release checklist

1. Protect main, release tags, workflows and repository variables. Set `HOBO_RELEASE_PUBLIC_KEY` to the armored **public** OpenPGP key and `HOBO_RELEASE_FINGERPRINT` to the full fingerprint of the actual signer (including a signing subkey if used). Keep signing keys offline from Actions.
2. Check the candidate workflow and ensure the working tree is clean. The workspace version and lockfile must agree. Review `bumpp.toml` before running `cargo bumpp`. It creates and pushes signed version commits and annotated tags. Only do this when intending to publish.
3. Tag builds verify the signed tag, commit, main ancestry and workspace version. After CI, six native builds and offline installer tests, the workflow attests and verifies all nine assets. Only the final job can upload and publish. An existing draft is resumed only on matching content. A public release is never overwritten.
4. The publisher uses the draft ID returned by GitHub. It retries release reads up to four times while GitHub catches up. If publication fails, preserve the tag and check for duplicate drafts, mismatched commits or conflicting assets. Once resolved, use **Re-run failed jobs** to reuse the verified artifacts. A rebuilt binary may differ, in which case use a new version. Windows Authenticode and macOS notarization are outside this workflow.
