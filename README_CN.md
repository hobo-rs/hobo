# Hobo

[English](README.md) · **简体中文** · [版本下载](https://github.com/hobo-rs/hobo/releases) · [反馈问题](https://github.com/hobo-rs/hobo/issues)

**在远程 Linux 机器上使用本机的 Git 身份、SSH 密钥、GPG 签名和代理，无需将私钥复制到服务器。**

Hobo 是一个命令行工具，只需安装在主力机上。拿到一台新服务器后，用已有的 SSH 别名就能预览并部署配置。连接后，你可以直接拉取代码，为提交和标签签名。

## 功能亮点

- 🪪 **Git 身份** — 多台服务器共用你的姓名、邮箱、默认分支和签名密钥指纹。
- 🔑 **SSH 与 GPG 转发** — 通过本机的 Agent 完成 Git 身份验证，为提交和标签签名。
- 🌐 **代理隧道** — 通过 SSH 共享本机的 HTTP、HTTPS 或 SOCKS5 代理，断线后自动重连。
- 🔍 **变更预览** — 提前查看哪些文件会被修改，发现与已有配置的冲突。
- 🔐 **加密同步** — 通过 GitHub 私有仓库或本地文件，在可信的主力机之间同步配置。
- ↩️ **配置还原** — 撤销 Hobo 做过的更改，保留其他手动修改。

## 安装

Hobo 支持 Windows、macOS 和 Linux（glibc），提供 x64 和 ARM64 两种架构的安装包。安装脚本会自动选择对应的压缩包并校验 SHA-256，也可以从 [GitHub Releases](https://github.com/hobo-rs/hobo/releases/latest) 手动下载。安装后运行 `hobo --version` 确认安装成功。

### macOS 和 Linux

```sh
curl -fsSL https://github.com/hobo-rs/hobo/releases/latest/download/install.sh | sh
```

默认安装到 `~/.local/bin`。如果该目录尚未加入 `PATH`，按安装脚本的提示设置即可。

### Windows PowerShell

```powershell
irm https://github.com/hobo-rs/hobo/releases/latest/download/install.ps1 | iex
```

上面的命令会将 `%LOCALAPPDATA%\Hobo\bin` 同时加入用户和当前 PowerShell 会话的 `PATH`，安装后可直接运行 `hobo --version`。如果使用的是 v0.1.0 安装脚本，请先重新打开终端。

## 更新 Hobo

```sh
hobo update --check
hobo update
hobo update --verify
hobo update --version v0.1.3
```

`--check` 只查询 GitHub 最新稳定版。直接运行 `hobo update` 会先显示版本和安装目录，确认后才替换当前程序。指定版本可以选择预发布版，降级还需加 `--allow-downgrade`。脚本中使用 `hobo update --yes --json`。

`hobo update --verify` 匿名获取 GitHub 公开构建证明，使用内置的 Sigstore 信任根在本地验证签名、证书和透明日志，并核对仓库、发布工作流、版本标签、文件名及 SHA-256。无需安装 `gh` 或登录 GitHub。目标与当前版本相同时仍会下载安装包、验证来源并比对程序摘要，不会重装。若 GitHub 限流、证明缺失或验证失败，更新会中止。遇到限流请稍后重试。JSON 中 `outcome` 标识操作结果，`current` 是启动命令时的版本，`installed` 是操作后的版本，`verified` 表示是否通过了额外的来源验证。

更新只支持官方安装脚本管理的安装目录，复用内置安装脚本检查 `.hobo-install`、SHA-256、压缩包内容和程序版本。替换后验证失败会回滚程序和安装记录。更新不修改 PATH、身份或远程配置，也不会终止运行中的服务。

独立安装器和自更新共用安装目录锁。程序版本检查限时 15 秒，来源验证限时 120 秒。若替换过程中异常中断，下次执行更新时会检查 `.hobo-transaction` 中的备份和摘要。恢复成功后，请重新运行更新命令。若记录不匹配，Hobo 会停止并保留备份供排查。`--check` 不触发恢复。Windows 上仍被服务占用的旧程序会留到后续安装或更新时再核对摘要并清理。

手动安装或旧版没有 `update` 命令时，请使用上面的安装方式，避免直接覆盖未知来源的文件。首次安装时若单独向安装脚本传入 `-Verify`（Windows）或 `--verify`（Unix），脚本会调用 GitHub CLI 验证公开证明，无需登录。Unix 脚本还会用到 `jq` 或 Python 3。

日常交互命令成功后，Hobo 最多每 24 小时在后台查询一次 GitHub。发现新版本会在后续交互命令结束时提示一次，即使两次使用相隔超过 24 小时也能收到提醒。后台不会自动安装。检查结果保存在 `~/.hobo/update.json`（设置了 `HOBO_HOME` 时使用该目录）。CI、非交互、`--json`、`--quiet`、`--no-input` 以及服务和守护进程命令会跳过后台检查。设置环境变量 `HOBO_NO_UPDATE_CHECK=1` 可关闭自动检查，仍可手动更新。

## 配置第一台服务器

以下命令都在**主力机上**执行。将 `dev` 换成你信任的 SSH 别名，先核对服务器的主机密钥，确认执行 `ssh dev` 时无需输入密码。

- **主力机** — 安装 Git 和 OpenSSH，配置 Git 全局 `user.name` 和 `user.email`。如果设置了 `user.signingkey`，请使用完整的 OpenPGP 指纹并安装 GnuPG。
- **服务器** — 使用 x64 或 ARM64 的 Linux 系统，安装 Bash、Git、awk 和 GNU coreutils。签名还需要 GnuPG。Hobo 会在远端用户的主目录下运行临时程序，请确保该目录允许执行程序。

### 1. 收集配置并预览

如果需要[共享本机代理](#共享本机代理)，请将下面的 `hobo add dev` 换成 `hobo add dev --proxy 17897`。端口号可改为服务器上的其他空闲端口。

```sh
hobo collect
hobo add dev
hobo diff dev
```

`collect` 读取本机的 Git 配置和公钥，`add` 检查 SSH 连接并在本机登记服务器。请在预览中核对文件变更和密钥指纹。

### 2. 部署并验证

```sh
hobo deploy dev --apply
hobo diff dev
```

如果出现签名确认提示，请核对后再批准。再次预览时应显示 **No changes**。运行 `hobo status --live` 可以查看所有已登记服务器的实时状态。

### 3. 连接并签名

运行 `hobo connect dev` 可以选择需要转发的服务。如果已经配置了 SSH 和 GPG 密钥，也可以直接同时转发两者。

```sh
hobo connect dev --agent --gpg
```

在这个会话中，Git 可以使用本机的 SSH 密钥，并自动为提交和标签签名。在 Windows 上使用转发功能需要安装 Git for Windows。在 macOS 和 Linux 上，请先将 SSH 密钥加载到本机的 SSH Agent。

> [!IMPORTANT]
> 转发期间，远端进程可以向本机请求身份验证或签名。请只向可信服务器转发。只需要普通终端时，运行 `hobo connect dev --no-forward`。

要验证签名，请在主力机运行 `hobo test dev`。经你确认后，Hobo 会在服务器上创建临时仓库，生成并验证一个签名提交和一个签名标签，随后删除临时仓库。测试提交不会推送到远端。

### 在普通 SSH、VS Code 和 AI 工作台中签名

升级后先运行 `hobo deploy dev` 预览，再用 `hobo deploy dev --apply` 更新服务器上的 Git 包装脚本。已打开的远程开发工具可直接使用同一账户的 Git 签名配置，不需要修改启动脚本或导出 `GNUPGHOME`。

- 如果已有 SSH 工具把本机 GPG extra socket 转发到了服务器的 `~/.ssh/dev-gpg.sock`，Git 会优先使用它。Hobo 不负责启动或重连这条外部 SSH 连接。
- 也可以在主力机保持一个 `hobo connect dev --gpg` 会话。会话内始终使用自己的转发。其他终端在没有上述外部 Socket 时可使用唯一的活动会话。有多个候选会话时，需在选定的会话内签名。
- Hobo 在 `~/.config/hobo/gnupg` 隔离 Git 签名配置，按需重建缺失的 Socket 链接。遇到其他进程占用的位置会停止，不替换现有链接或 Socket。关闭所有转发后，Git 仍可验签，签名需要重新授权。

验签只读取受管公钥库，无需选择转发会话。外部 Socket 残留且系统确认已无对应端点时，Hobo 可以使用唯一的活动授权。Agent 超时或拒绝请求时会停止签名，避免切换到其他控制端。Hobo 只清理自己登记的失效链接，保留外部 Socket。

`hobo doctor dev` 检查普通远程会话的 Git 配置、转发来源、Agent 响应、Socket 映射和密钥指纹。首次签名前映射可能尚未建立。已有转发可用时，下一次 Git 调用会创建映射。默认检查不启动 Agent、不签名，也无法读取特定 IDE 进程或仓库的配置覆盖。`hobo doctor dev --check-agents` 还会单独新建临时转发进行测试。

## 共享本机代理

部署时，Hobo 会把代理环境变量写入服务器的 `~/.bashrc`。请先在主力机上启动隧道，再打开新的远端 Bash 会话使用代理。

如果登记服务器时指定了 `--proxy 17897`，以下示例会将**服务器上的 `127.0.0.1:17897`** 转发到**主力机上的 `127.0.0.1:7897`**。请把 `7897` 换成本机代理的 HTTP 端口，例如 Clash 的混合端口。

```sh
hobo proxy --check
hobo service start dev --local-port 7897
hobo doctor dev --check-proxy
```

关闭终端后，后台服务会继续维持隧道，网络恢复后会自动重连。使用期间需要保持主力机和代理在线。最后一条命令会在服务器上通过 `curl` 验证能否经代理访问 GitHub 的 HTTPS 服务。

运行 `hobo service stop dev` 可以停止隧道。如需登录时自动启动，先运行 `hobo service install dev --local-port 7897` 预览，确认后加上 `--apply` 再执行一次。

## 在主力机之间同步

先创建一个专用的 **GitHub 私有仓库**，将下面的 `owner/hobo-vault` 换成你的仓库名。Hobo 会在本机加密配置，默认包含 Git 设置、公钥和已登记的服务器。备份私钥需要单独选择并确认。

| 在哪里执行 | 命令 |
| --- | --- |
| 第一台主力机，首次创建配置库 | `hobo init gh:owner/hobo-vault --create` |
| 另一台可信主力机，首次关联配置库 | `hobo init gh:owner/hobo-vault` |
| 修改了配置的主力机 | 先运行 `hobo collect`，再运行 `hobo push` |
| 接收更新的主力机 | `hobo pull` |

按提示输入 GitHub 令牌和配置库密码。将令牌的访问范围限定在这个仓库，上传时需要 **Contents** 读写权限。配置库密码丢失后无法重置，请另行保留恢复副本。

## 更新或还原服务器

`push` 和 `pull` 用于在主力机之间同步配置。要修改服务器，请先用以下命令预览，确认后加上 `--apply` 再执行一次。

| 命令 | 用途 |
| --- | --- |
| `hobo sync --all` | 将本机配置同步到所有未暂停同步的服务器。 |
| `hobo clean dev` | 清理 Hobo 管理的配置项和文件。 |
| `hobo restore dev` | 将 Hobo 管理的配置恢复到部署前的状态。 |
| `hobo remove dev` | 清理服务器上的配置并移除本机登记记录。 |

清理前请先关闭转发会话并停止代理服务。如果服务器离线导致移除操作尚未完成，请在恢复连接后重试。在此之前，原有访问权限可能仍然有效。执行 `clean` 或 `restore` 后，可用 `hobo deploy dev --apply` 恢复同步。

运行 `hobo --help` 查看所有命令，或用 `hobo <command> --help` 查看某条命令的详细用法。

## 许可证

[MIT](LICENSE)
