# Hobo

Portable development identity for SSH-accessible Linux machines. **Early development.** The [design documents](https://github.com/hobo-rs/design-docs) describe the intended product. Use a disposable target first.

## Develop

Build with stable Rust and `cargo build --locked`. Run `cargo test --workspace --locked` and, on Linux, `python3 tests/target_test.py`. The latter generates disposable keys in temporary home directories.

## First deployment

Use a trusted SSH alias with a verified host key and working non-interactive authentication. The controller needs Git and OpenSSH. The Linux account needs Python 3.9+, Git, Bash and, for signing, GnuPG. No remote Hobo install is required.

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

Target writes require `--apply`. Signing key changes require `--accept-signing`. Run the same command without these options first to preview. `clean` removes managed blocks, `restore` also removes an empty authorized_keys file originally created by Hobo. Both preserve unrelated manual edits and stop on conflicts. `remove` cleans before deleting the local registration. `export dev -o bundle.json` creates a public-only bundle for `hobo setup bundle.json` on Linux. Use `--json` for scripts.

The proxy option writes Bash HTTP proxy settings pointing at the selected loopback port. Provide the actual tunnel separately. Signing uses the account's GPG agent or a forwarded agent. Do not forward credentials to an untrusted host.
