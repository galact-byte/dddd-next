# 本地第三方依赖补丁

## httpx

- 上游模块：`github.com/projectdiscovery/httpx`，当前源码版本和上游模块校验和见 [httpx-upstream.json](httpx-upstream.json)。校验和对应未打补丁的官方 Go 模块。
- 本地目录：`third_party/httpx/`，保留上游完整模块源码、许可证与嵌入资源。
- 许可证：MIT，保留 `httpx/LICENSE.md`、上游源码和版权声明。
- 接入方式：根目录 `go.mod` 的 `replace`。普通 `go test` / `go build` 自动使用本地副本，不需要临时构建参数。
- 补丁：[httpx-ratelimiter.patch](httpx-ratelimiter.patch)。将限速器改为指针保存，不改变扫描速率、网络超时或公开 API。

### 修复原因

httpx 把已经启动后台协程的 `ratelimit.Limiter` 按值复制。后台协程更新原子计数器时，结构体复制产生数据竞争。补丁修改字段和三个构造调用，避免复制正在使用的限速器。

相关回归位于 `internal/discovery/httpprobe/` 和 `internal/app/`，包含 HTTP 指纹、图标采集及取消流程。

### 自动维护

Dependabot 每周集中检查 Go 依赖，httpx 也包含在内。根目录的 httpx 版本在依赖更新 PR 中发生变化后，[Sync httpx source](../.github/workflows/httpx-source-sync.yml) 会执行以下流程：

1. 从官方 Go 模块获取对应稳定版本，复制完整源码，在临时目录重新应用限速器补丁。上游已包含相同修复时不重复打补丁；其他冲突明确失败，不改写现有源码和来源记录。
2. 运行 `go mod tidy`、模块校验、全仓测试、相关竞态测试、实际程序构建和两项 CLI 冒烟。
3. 全部通过后，把源码、来源记录及必要的模块变化提交回同一 PR 分支，并重新触发 Dependency checks。分支被其他提交更新时停止写入，不强推覆盖。

准备和测试任务只有读取权限；写入任务只应用限定目录的源码补丁，不运行 PR 代码。整个流程不需要允许 Actions 创建 PR，也不自动合并、打标签或发布版本。普通依赖升级随项目后续功能或修复版本交付。

[Dependency checks](../.github/workflows/dependency-check.yml) 还会核对根模块版本与来源记录，阻止只更新版本号、实际仍用旧本地源码的假升级。同版本的依赖维护不会重新覆盖 httpx 本地模块中的依赖修改。

### 冲突与手动维护

补丁冲突或新版共享依赖与 Nuclei 等组件不兼容时，需要在更新 PR 中修正并重新检查。不要只改来源记录来绕过版本检查。上游采用了另一种等效修复时，也应先人工核实并调整补丁；是否移除本地替换另行决定。

已有依赖 PR 可以从 Actions 中手动运行 Sync httpx source，输入 PR 编号重新同步。仅支持同仓库、以默认分支为目标的未关闭 PR。

本地手动升级示例：

```bash
# 先将根 go.mod 的 httpx require 更新到目标稳定版本
python3 .github/scripts/sync_httpx.py
go mod tidy
python3 .github/scripts/sync_httpx.py --check
go mod verify
go test -p=2 -count=1 ./...
go test -p=2 -race -count=1 ./internal/discovery/httpprobe ./internal/app
go vet -p=2 ./...
```

随后按[开发指南](../docs/development.md#实际程序测试)构建程序并执行冒烟。仅源码复制或版本一致性校验通过，不代表新版已与整个项目兼容；跨平台和原生权限相关能力仍需对应平台检查。

### 注意事项

- 同步工具从 Go 模块缓存复制源码，不向缓存中的文件打补丁。
- `.gitignore` 已对本地副本放行，避免上游嵌入的 HTML 被全局 `*.html` 规则漏掉。升级时检查源码与资源是否完整入库。
- 只保留必要的本地修复，不额外改写上游业务逻辑；补丁应保持可审查、可移除。

## 扫描依赖：受控拨号补丁

- fingerprintx 固定为 `v1.1.15`，来源及未修改模块的校验和见 [fingerprintx-upstream.json](fingerprintx-upstream.json)。本地副本为 `third_party/fingerprintx/`，保留 Apache-2.0 的 `LICENSE` 与附带第三方许可证。
- Nuclei 固定为 `v3.11.1`，来源及未修改模块的校验和见 [nuclei-upstream.json](nuclei-upstream.json)。本地副本为 `third_party/nuclei/`，保留 MIT 的 `LICENSE.md` 与 JS 库目录的附带许可证。
- gokrb5 固定为 `v8.4.4`，来源见 [gokrb5-upstream.json](gokrb5-upstream.json)，保留 Apache-2.0 的 `LICENSE`；retryabledns 固定为 `v1.0.117`，来源见 [retryabledns-upstream.json](retryabledns-upstream.json)，保留 MIT 的 `LICENSE.md`。
- 根 `go.mod` 的本地 `replace` 自动生效；不修改全局模块缓存，不升级这些依赖的版本，也不更改独立运行时的默认授权策略。
- 可审查补丁为 [fingerprintx-controlled-network.patch](fingerprintx-controlled-network.patch)、[nuclei-controlled-network.patch](nuclei-controlled-network.patch)、[gokrb5-controlled-network.patch](gokrb5-controlled-network.patch) 与 [retryabledns-controlled-network.patch](retryabledns-controlled-network.patch)。以未修改的固定版本源码为基线，包含新增文件。
- fingerprintx 的普通 TCP/UDP、TLS 与 SSH 登录入口接受受控拨号；SSH 登录单独使用 `exploit` 权限，不能借用普通服务识别权限。Nuclei 增加按执行实例绑定的拨号注入，并接入 HTTP、原始 HTTP、网络协议、SSL、WebSocket、SSH、rsync 与 Kerberos 原始报文发送入口。原始 HTTP 的单次请求选项也必须保留受控拨号，不能用覆盖选项清掉限制。
- 回归位于 `internal/discovery/servicedetect/` 与 `internal/scanner/nuclei/netguard*_test.go`，包含拒绝后不能直连，以及 TCP、UDP、域名、TLS、真实 SSL 模板和 Kerberos 原始报文的允许路径。测试通过不表示整个 Nuclei 的全部网络入口已经受控。

### 底层 DNS、Kerberos 与生命周期

此前确认的 Kerberos 服务票据和 DNS 模板内部直连已接入受控拨号，包含 KDC 的 SRV 发现。Nuclei 模板 DSL 的解析函数按执行实例绑定受控上下文，变量、请求路径、匹配器、提取器与渲染入口复用同一限制；关闭引擎会取消在途查询，已编译对象不得恢复联网。对应允许、拒绝、关闭与跨实例隔离回归位于 `internal/scanner/nuclei/netguard*_test.go`。

原始 ICMP/SYN 由调用端的受控执行器处理，而不是伪装成 TCP 代理流量；原始 SYN 不可用时必须明确失败，不回退 TCP connect。第三方检索与 Interactsh 的配套后端通过外发网关逐请求审批；未配置 OOB 服务时保持关闭，不能回退公共服务。受控 Interactsh HTTP 客户端不能被普通目标代理覆盖，轮询与回调结束后才能关闭该轮结果流。

SDK 初始化时，关闭更新或配置受控拨号的实例均跳过独立版本检查和模板更新，避免更新客户端绕过受控通道。回归 `lib/controlled_updates_test.go` 以独立进程验证这两种配置不会产生启动版本请求；更新传输在测试中被截获，不访问公共更新服务。

配套调用端的 Windows 隔离执行器已通过真实 headless/签名 code 模板命中、越界接收端和三条退出清理路径的本地验收；该能力默认关闭，要求已安装的 Sandboxie、受控执行器及对应授权。其他平台不因此获得同等隔离支持，现有测试也不代表全进程抓包或任意网络协议均已验证。

### 维护与回滚

这四份源码目前手动维护，现有 httpx 自动同步工作流不会替它们更新源码。升级时同时核对根模块版本、来源记录、完整源码与许可证，重新生成并复核补丁，重跑拒绝、允许和停止回归；不能只改版本号或来源记录。现有依赖维护检查对这四个副本尚未增加专用一致性校验。

本地核对补丁与当前源码是否对应，可在仓库根目录执行 `git apply --reverse --check third_party/fingerprintx-controlled-network.patch` 及其余三个依赖的对应命令。该命令只检查、不回退文件。真正移除本地替换会恢复上游自行建连行为，必须同时保留受限启动策略，不得当作兼容性重试自动执行。
