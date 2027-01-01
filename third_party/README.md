# 本地第三方依赖补丁

本文面向维护本地 Go 模块副本的开发者。五份完整源码由根 `go.mod` 的相对路径 `replace` 接入，源码构建必须保留这些目录；普通测试和构建无须额外参数。

| 本地目录 | 上游模块 | 来源记录 | 许可证 | 补丁 |
| --- | --- | --- | --- | --- |
| `httpx/` | `github.com/projectdiscovery/httpx` | [httpx-upstream.json](httpx-upstream.json) | MIT，`LICENSE.md` | [限速器修复](httpx-ratelimiter.patch) |
| `fingerprintx/` | `github.com/praetorian-inc/fingerprintx` | [fingerprintx-upstream.json](fingerprintx-upstream.json) | Apache-2.0，`LICENSE` | [受控拨号](fingerprintx-controlled-network.patch) |
| `nuclei/` | `github.com/projectdiscovery/nuclei/v3` | [nuclei-upstream.json](nuclei-upstream.json) | MIT，`LICENSE.md` | [受控执行与拨号](nuclei-controlled-network.patch) |
| `gokrb5/` | `github.com/jcmturner/gokrb5/v8` | [gokrb5-upstream.json](gokrb5-upstream.json) | Apache-2.0，`LICENSE` | [Kerberos 拨号](gokrb5-controlled-network.patch) |
| `retryabledns/` | `github.com/projectdiscovery/retryabledns` | [retryabledns-upstream.json](retryabledns-upstream.json) | MIT，`LICENSE.md` | [DNS 拨号](retryabledns-controlled-network.patch) |

来源记录中的版本和校验和对应未打补丁的官方 Go 模块，不是修改后目录的哈希。保留完整上游源码、嵌入资源、版权声明及各目录附带的第三方许可证；不通过删文件缩减副本。

## 统一检查与升级

[同步工具](../.github/scripts/sync_local_modules.py) 默认处理全部五份模块，也可使用 `--module httpx` 等参数选择一个模块。`--check` 不下载或修改文件，检查根模块版本与来源记录、模块身份、许可证、代表性源码文件、本地替换路径和补丁反向适用性。它不替代完整文件树审查或功能测试。

```bash
python3 .github/scripts/sync_local_modules.py --check
go mod verify
go test -p=2 -mod=readonly -count=1 ./...
bash .github/scripts/test-local-modules.sh
go vet -p=2 ./...
```

根模块的 `go test ./...` 不包含嵌套模块自身的测试。[补充测试入口](../.github/scripts/test-local-modules.sh) 显式运行 Nuclei 的启动更新、Interactsh 客户端和 headless 管道回归，以及 retryabledns 的连接入口静态检查。DNS 检查会启动自己的 `go list`；入口在临时 modfile 中复用根模块依赖版本，并沿用根模块已选定的 Go 工具链，避免测试另一套旧依赖，不改本地副本或 Go 缓存。Windows Git Bash 如没有 `python3`，可设置 `PYTHON=python`。临时目录跟随当前进程的 TMP/TEMP 设置。

这些是本项目补丁相关的聚焦回归，不是五个上游项目的全量测试；fingerprintx 的部分上游测试需要 Docker。HTTP、服务识别、DNS、TLS、Kerberos 和受控扫描的集成回归另在根模块的 `internal/discovery/`、`internal/app/`、`internal/scanner/nuclei/` 中运行。浏览器、原始套接字和其他平台能力需另行验证。

手动升级时先调整根 `go.mod` 中对应模块的要求版本，再执行：

```bash
python3 .github/scripts/sync_local_modules.py
go mod tidy
python3 .github/scripts/sync_local_modules.py --check
# 继续运行上述检查，并按开发指南构建和执行实际程序冒烟。
```

工具只接受当前主版本内的稳定版本；降级、预发布版、补丁冲突必须人工复核。它在同盘临时目录复制上游完整模块并打补丁，验证成功才替换源码和来源记录；不会给模块缓存打补丁。同版本保持本地依赖维护改动，不重新覆盖。上游已包含同样修复时不重复打补丁，无法正向或反向应用时显式失败。替换失败会恢复旧源码和记录；恢复也失败时保留旧副本并给出路径。

全部补丁固定 LF。httpx 补丁以模块目录为基准，其余四份以仓库目录为基准；同步工具分别处理对应的路径层级。在仓库根目录可单独检查，例如 `git apply --reverse --check third_party/nuclei-controlled-network.patch`；只检查，不回退文件。

## 自动维护

Dependabot 每周检查根模块和五份本地模块的依赖。[源码同步工作流](../.github/workflows/httpx-source-sync.yml) 沿用原文件名，显示名称为 Sync local module sources；它复用已有依赖 PR：

1. 使用默认分支上的可信同步工具，按 PR 的根模块要求同步五份源码及补丁。补丁冲突或不兼容明确失败，不忽略模块、不静默移除补丁。
2. 运行模块整理、来源及补丁检查、全仓和嵌套模块聚焦回归、竞态检查、构建及 CLI 冒烟。
3. 全部通过后，仅把五份源码、来源记录及必要的根模块变化提交回同一 PR。分支被其他提交更新时停止，不强推覆盖。

准备和测试任务只有读取权限；写入任务不运行 PR 代码，保留限定路径与提交校验。仅支持同仓库、以默认分支为目标的未关闭 PR，自动触发限 Dependabot；人工可输入已有 PR 编号重试。不自动合并、打标签或发布版本。

[Dependency checks](../.github/workflows/dependency-check.yml) 对整个 `third_party/` 和维护配置变更触发检查，阻止只更新要求版本、实际仍使用旧副本的假升级。版本间兼容约束见[开发指南](../docs/development.md)。

## 补丁职责与安全边界

httpx 把已启动后台协程的 `ratelimit.Limiter` 按值复制会产生数据竞争；补丁改为指针，不改变速率、超时和公开 API。

fingerprintx 的普通 TCP/UDP、TLS 与 SSH 登录接受受控拨号，SSH 登录单独使用 `exploit` 权限，不能借用普通服务识别权限。通用 HTTP 探测优先于 MongoDB，避免非标准端口的 HTTP 服务耗尽识别期限；按默认端口优先匹配的顺序不变。

根模块将 `github.com/ysmood/got` 的实际源码固定为 v0.41.0，以兼容 Nuclei 现有 Rod 对 `lib/lcs` 的运行时依赖与新版 httpx 的 Rod 分叉；升级或移除该版本约束时须一起复测两套 SDK。当前 uncover 仍使用 Censys 的字符串凭据接口，goimpacket 仍使用 go-msrpc 的旧认证接口，因此根模块分别保留 Censys SDK v0.25.30 和 go-msrpc v1.2.12；升级前须确认上游调用已适配。zgrab2 保留 v0.1.8：v1.0.0 移除了 Nuclei SSH 库仍调用的 `ssh.MakeSSHConfig`，不能仅提高版本号。

Nuclei 按执行实例绑定拨号，接入 HTTP、原始 HTTP、网络协议、SSL、WebSocket、SSH、rsync 与 Kerberos 报文入口；原始 HTTP 的单次请求选项不得覆盖限制。

底层 DNS、KDC SRV 发现和模板 DSL 解析复用执行实例的受控上下文。关闭引擎取消在途查询，已编译对象不得恢复联网。回归包含拒绝、允许、取消、关闭与跨实例隔离，测试通过不代表 Nuclei 所有入口均已受控。

原始 ICMP/SYN 由调用端受控执行器处理；SYN 不可用须明确失败，不回退 TCP connect。检索与 Interactsh 配套后端通过外发网关逐请求审批；未配置 OOB 服务时关闭，不回退公共服务。Interactsh 客户端不得被普通目标代理覆盖，轮询与回调结束后才能关闭结果流。

SDK 关闭更新或配置受控拨号时，跳过独立版本检查和模板更新。启动回归在子进程截获更新传输，不访问公共更新服务。

配套调用端的 Windows 隔离执行器默认关闭，要求已安装 Sandboxie、受控执行器和对应授权。此前的 headless/签名 code 模板验收不构成其他平台隔离支持，也不代表全进程抓包或任意网络协议已验证。

移除本地替换会恢复上游自行建连行为，不能当作兼容性重试。移除前须另行评估受限启动策略；不得只改版本号、来源记录或删除安全回归来让检查通过。
