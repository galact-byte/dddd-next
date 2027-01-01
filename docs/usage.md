# 使用指南

[返回首页](../README.md) · [迁移指南](migration.md) · [开发指南](development.md)

首页保留首次运行必需的说明；本文补充配置、更多示例和排错细节。完整参数及有效别名使用 `dddd help` 查看。

## 扫描示例与检测范围

以下示例使用 Linux shell。Windows PowerShell 将 `./dddd` 换为 `.\dddd.exe`；CMD 可直接使用 `dddd.exe`，测绘语句的引号写法见后文。

```bash
# 多个目标可混合文件和直接目标，文件每行一个目标
./dddd -t "目标 列表.txt" -t 192.0.2.1 -p 80,443

# 全端口或自定义端口段
./dddd -t 192.0.2.1 -p all
./dddd -t 192.0.2.1 -p 8000-9000

# 从文件读取较长端口列表，避免终端命令长度限制
./dddd -t 192.0.2.1 -pf "端口列表.txt"

# 仅收集资产；可选启用 ICMP 存活预筛
./dddd -t 192.0.2.0/24 -no-poc
./dddd -t 192.0.2.0/24 -ping -no-poc

# 按 POC 名称或 ID 片段筛选，不依赖指纹映射
./dddd -t http://example.com -poc nacos
./dddd -t http://example.com -poc CVE-2021-29441

# 全量 Nuclei 模板；也可按严重度或标签筛选
./dddd -t http://example.com -full
./dddd -t http://example.com -severity critical -severity high

# 子域名枚举；-nsb 跳过主动字典爆破，-ns 跳过被动枚举
./dddd -t example.com -sd
```

默认按产品指纹精准匹配 POC，同时对存活的 Web 目标运行通用 POC 集合，不要求先识别出产品指纹；`-no-general` 关闭精准模式中的通用集合。默认还会运行 GoPoC 和 Shiro 检测。`-no-brute` / `-ngp` 关闭 GoPoC，不关闭 Nuclei 或 Shiro；`-no-poc` 关闭全部漏洞检测。

| 能力 | 范围 |
| --- | --- |
| 主动指纹 | DSL 支持与、或、非及括号；产品路径探测可发现 `/nacos/`、`/druid/` 等子路径产品，`-no-dir` 关闭路径探测 |
| 被动指纹 | httpx / Wappalyzer 技术栈及版本识别，参与 POC 选择 |
| 登录页面 | 从已取得的 HTML 响应识别登录表单，记录为资产信息，不尝试密码 |
| 页面路径发现 | `-discover-paths` 按有限内置列表发现页面，独立于产品指纹，默认关闭 |
| 子域名与服务 | subfinder 被动枚举、带泛解析检测的字典爆破、DNS 解析、TCP 端口扫描及 fingerprintx 服务识别 |
| 弱口令 | SSH、FTP、MySQL、PostgreSQL、Redis、MSSQL、Oracle、MongoDB、SMB、RDP、Telnet |
| 协议检测 | MS17-010、memcached / ADB / JDWP / Telnet 未授权、NetBIOS 与 RPC Endpoint Mapper 信息探测 |
| 过滤与凭证 | Nuclei 严重度 / 标签过滤、Interactsh 带外检测、自定义凭证 `-up` / `-upf` |

CDN 默认标记但继续探测，`-skip-cdn` 排除，`-ac` 覆盖排除设置。Hunter 低感知模式 `-lpm` 基于测绘返回的 banner 识别指纹，只跳过主动资产探测；后续漏洞检测仍可能发请求，仅收集资产时配合 `-no-poc`。

### 登录页面与可选路径发现

HTTP 探测识别出登录表单时，会在文本、JSON、HTML 报告及资产 CSV 的指纹信息中记录「登录页面」。识别复用现有响应，不增加登录请求，不提交表单；纯 JavaScript 渲染、没有返回 HTML 表单的登录界面不在此识别范围内。

需要额外寻找常见页面时，显式启用路径发现：

```bash
# 仅收集资产，同时发现常见页面；不执行漏洞检测
./dddd -t http://example.com -no-poc -discover-paths

# 限制每个源的候选路径数量；-no-dir 只关闭原有产品路径探测
./dddd -t http://example.com -no-poc -no-dir -discover-paths -discover-paths-limit 3
```

每个源（协议、主机与端口的组合）先请求两个随机不存在的路径作为错误页基线，再安排候选路径。内置 12 条路径，不递归、不使用外部大字典；`-discover-paths-limit` 默认为 12，可设为 1–100，实际候选数不超过内置列表长度。每源最多安排 12 个候选及两个基线请求，不含普通 HTTP、产品路径探测或后续 POC 的请求。相同源只安排一轮；已知页面不重复探测，基线不完整时跳过该源。

该阶段不跟随重定向、不尝试替换协议、不采集 favicon，沿用代理与 HTTP 超时设置。只保留内容与错误页基线不同的非空 HTTP 2xx 文本页面，并保守过滤动态错误页；统一返回 200、403 或跳转到登录页不会直接作为发现。基线比较不能保证识别所有软 404，结果仍需人工复核。

「路径发现」和「登录页面」都是资产信息，不计入漏洞，也不直接选中产品专属 POC。返回成功不等于存在敏感信息泄露；泄露结论仍由实际命中的检测规则给出。`-no-general`、`-no-web-poc`、`-no-poc` 只控制对应的漏洞检测，不关闭已启用的资产发现。

### 端口文件

`-pf <文件>` 与 `-portf <文件>` 等价，替代命令行中的 `-p` / `-port`。文件使用 UTF-8，可带 BOM；支持 Windows 换行、空行和以 `#` 开头的整行注释。每行可写单个端口、逗号分隔的列表或区间，例如：

```text
# 常用端口
80,443
8000-8100
8848
```

读取后会去重并按端口排序，`-np` / `-no-port` 仍可排除其中的端口，TCP 与 SYN 使用相同集合。每行也可使用 `all` / `full` 表示 1–65535。

不能同时指定 `-p` 和端口文件参数。文件不存在、没有有效内容或含非法端口时，程序会在扫描前报错退出，不回退默认端口；非法端口会注明文件路径和行号。此参数只改变需要端口扫描的目标所用的端口集合，不改写 URL 或 `IP:端口` 等目标自带的端口。

### 自定义凭据

使用 `-up user:pass` 补充凭据，多组凭据可重复指定 `-up`；`-upf <文件>` 从文件中每行读取一组。兼容 `user : pass`，以首个冒号分隔用户名和密码，密码中后续的冒号会保留；空密码写作 `user:`。自定义凭据优先于内置字典尝试，不修改原字典文件。

### 扫描边界与取消

- `-np` / `-no-port` 对 TCP 与 SYN 的端口扫描均生效；指定端口全部被排除时不启动端口扫描，也不会恢复默认端口集。
- `-ping -nip` 且未启用 `-tp` 时，没有有效的存活探测方式，直接保留目标进入后续扫描。
- HTTP 指纹探测会采集 favicon，可能增加图标请求。取消后停止调度剩余目标与产品目录；已经调度的请求仍可能执行，需要等待结束或超时，不保证瞬时停止。
- Shiro 密钥命中需重复验证，并通过同形态的随机错误密钥对照；错误/拦截响应或统一去掉 Cookie 的挑战页不能直接视为有效密钥。差异响应验证不能替代真实环境的人工确认。
- `-ni`、`-iserver`、`-itoken` 只调整 Interactsh 设置，保留原有模板、标签、严重度和并发配置。
- 实验选项 `-headless`、`-code` 默认关闭，与 `-no-poc` / `-no-web-poc` 互斥；code 模板仍需通过 Nuclei 签名校验。受控宿主模式必须由 Windows 内核确认处于指定 Sandboxie 沙箱且 WFP 已启用，仅设置环境变量不能通过校验。受控 headless 使用 DevTools 继承管道，不接受外部 CDP 地址，也不自动下载浏览器。完整隔离模板的成品验收尚未完成，不代表正式支持任意模板；非受控模式并不提供该隔离保证。

## 扫描进度与结果状态

TCP 端口扫描、服务识别、HTTP 探测、产品路径探测、GoPoC 和 Nuclei 批次向标准错误输出进度。交互终端每两秒在同一行刷新，发现结果另起一行保留；重定向到文件或管道时每 30 秒输出一条，各阶段结束时保留汇总。进度包括完成数量、耗时及能识别的超时，最终汇总还包括完成速率和未成功数量。

端口扫描按主机与端口组合计数，服务识别按端点计数；HTTP 按实际返回的结果事件计数，与输入目标不一一对应，不显示目标完成百分比。GoPoC 的「漏洞结果」是已发现结果数，不代表完成度；Nuclei 只统计批次，不显示模板级百分比。

TCP 扫描先覆盖全部待扫端口，再对首轮超时的端点补扫一次，分别显示「TCP 端口扫描」与「TCP 超时复扫」进度。补扫沿用原并发上限和单次超时，两阶段独立计数；不会继续重试。这样可避免超时重试阻挡后续端口的首次探测，但不保证总耗时缩短。

拒绝连接、网络不可达和权限错误等非超时错误不进入补扫。除拒绝连接和超时之外的连接错误会告警，提示结果可能不完整；受控中继连接失败也不解释为目标端口关闭。开启 `-a` 后，审计日志记录补扫端点数、异常连接数量及首个原始错误。

取消后会显示实际已处理数量，并等待在途操作收尾，不会把未执行的任务补成已完成。`nuclei outcome` 区分批次正常返回且零命中、产生匹配、执行失败和取消；没有适用模板时会另行提示跳过。正常零命中只表示该批次未返回漏洞结果，不代表所有请求均成功或目标没有漏洞。所有已执行的 Nuclei 批次均失败时，程序仍会写完报告，并以非零状态退出。未匹配到适用模板，或确认候选模板均被标签等筛选条件排除时，按跳过处理，不算执行失败；部分批次失败时请查看各批次提示。

### Spring Env 风险等级

Spring Env 检测结果（`springboot-env`、`springboot-env-all-check`、`hikivision-env`）依据命中响应中的配置值评估，不直接照搬模板等级：

- 高危：识别到未脱敏的密码、Token、密钥等敏感字段，或连接 URL 中包含未脱敏凭据。表示敏感值暴露，不代表已经验证凭据有效或完成后续利用。
- 中危：识别到内部服务地址、数据库连接配置、用户名等信息，但未识别到明文凭据。
- 低危：端点暴露，但未识别到上述信息；星号脱敏值、空值和配置占位符不视为明文凭据。

结果摘要说明评级依据及字段名，不额外打印敏感值；原始响应仍随报告保留，请妥善保管。响应缺失、截断或无法解析时保留模板原始等级，字段识别也不能代替人工复核。

`-severity` 仍按扫描前的模板等级选择待执行规则，而非事后评估等级。专项检查 Spring Env 时可用 `-poc springboot-env`，不要叠加严重度过滤，以免低等级模板在执行前被排除。

## 配置目录

Release 版是单文件二进制，内置指纹、字典、映射和 legacy POC 等基础配置。Windows 和 Linux 均使用**程序所在目录的 `configs/`**：已有目录保留不覆盖，不存在时在该处释放内置配置。切换工作目录不会改变配置位置，也不会自动转到用户下载目录。

例如：

```text
Windows 程序 E:\Tools\dddd\dddd.exe → E:\Tools\dddd\configs
Linux 程序 /opt/dddd/dddd             → /opt/dddd/configs
```

请将程序放在可写目录。基础配置准备失败时会报告实际路径并停止，不会悄悄换一个位置写入。自定义指纹、字典或 legacy POC 放在程序同级 `configs/`；也可用 `-fy`、`-wy`、`-dy`、`-swl` 分别指定指纹、POC 映射、路径探测配置和子域名字典。

未记住或指定其他模板目录时，`dddd update` 将官方模板下载到 `<程序目录>/configs/nuclei-templates`。若只需将模板更新到其他可写位置，可用 `dddd update -nt <目录>`；显式指定或已记住模板目录的更新不要求先在程序旁释放基础配置。扫描仍需要可用的基础配置。

**旧版升级**：不会自动搬迁或删除旧版 `~/Downloads/dddd-next/configs`（Windows 为 `%USERPROFILE%\Downloads\dddd-next\configs`）或原工作目录里的配置。若要沿用其中的自定义配置及已下载模板，请在程序同级尚无 `configs/` 时，将旧目录完整复制到程序同级；已有同级配置时请先备份并核对差异，避免覆盖。通过 `dddd update -nt <目录>` 保存过的模板路径继续有效。

## 离线规则体检

```bash
./dddd doctor
./dddd doctor -fy configs/fingers/finger.yaml -wy configs/pocs/mapping.yaml -nt /data/nuclei-templates
```

`doctor` 检查指纹表达式、精准模式映射引用的模板、模板结构、HTTP 匹配器及 HTTP 字典文件，逐项输出文件和原因；发现问题返回非零退出码。不要求扫描目标，不下载模板、不创建配置、不发起扫描，也不执行模板脚本。默认读取程序旁已有的 `configs/` 及已记住的模板目录；`-config-dir <目录>` 可检查另一套已有配置。

检查的模板与精准扫描一样优先使用更新库、再回退 legacy；未被映射引用的模板不在本命令范围内。通过体检不等于已验证模板实际执行、其他协议运行时资源或目标适用性；工作流子模板也需另行验证。运行 `dddd doctor --help` 查看选项。

## 更新本体与模板

本体升级命令从 **v0.1.49** 起支持；更早的发行版只有 `dddd update` 更新模板，需要先手动下载一次新版。

| 命令 | 行为 |
| --- | --- |
| `dddd upgrade` | 下载对应平台的最新稳定版，校验 SHA-256 后替换当前程序 |
| `dddd upgrade --check` | 只检查本体版本，不下载程序、不修改本地文件 |
| `dddd update` | 刷新官方 Nuclei 模板，显示版本及是否有变化 |
| `-nt <目录>` / `-nuclei-template <目录>` | 更新时指定并记住模板目录，扫描时仅覆盖本次 |

```bash
./dddd upgrade --check
./dddd upgrade
./dddd update -nt /data/nuclei-templates

# 成功后记住目录，后续更新和扫描自动复用
./dddd update

# 只对这次扫描使用另一个模板目录
./dddd -t http://example.com -nt /data/other-nuclei-templates

# 模板目录参数的长写法等效
./dddd update --nuclei-template /data/nuclei-templates
```

`-nt` / `-nuclei-template` 均接受单横杠或双横杠。更新子命令单独运行，不与扫描参数混用；`-up user:pass` / `-username-password` 继续表示自定义凭证。本体与模板分别更新，普通扫描不自动检查或下载本体更新。

模板更新调用系统 Git，已有模板发生变化时显示更新前后的提交版本。成功后记住指定目录，记录保存在用户配置目录的 `dddd-next/templates.json`。

Nuclei SDK 的配置与独立安装的 Nuclei 分开保存，位于用户配置目录的 `dddd-next/nuclei/`，Windows 默认为 `%APPDATA%\dddd-next\nuclei\`，Linux 默认为 `~/.config/dddd-next/nuclei/`，macOS 默认为 `~/Library/Application Support/dddd-next/nuclei/`。其中 `.templates-config.json` 保存 SDK 状态，`.nuclei-ignore` 保存本工具的排除标签和文件规则；首次扫描时创建空排除规则，已有私有规则保留。若要排除本工具的模板，请修改此处的 `.nuclei-ignore`，或使用扫描参数 `-exclude-tags`。

所有扫描模式均按 `-nt` 指定目录、已记住目录、程序同级 `configs/nuclei-templates` 的顺序选择模板根目录，模板引用的相对路径资源也使用该目录解析。独立 Nuclei 的配置及忽略规则不会被读取或修改，已有文件不迁移；继承的 `NUCLEI_CONFIG_DIR` 在本进程内改为私有目录。私有目录准备失败时明确退出，不回退到独立 Nuclei 配置。若主动用 `-nt` 指向独立 Nuclei 正在使用的模板目录，两者仍共用该目录中的模板文件，模板更新会影响双方。

模板目录是只含最新提交、不含标签的浅克隆。首次下载约 15 MiB；之后每次更新只获取上游最新提交，再把目录重置到该版本，只传输变化的对象，历史不会累积。重置前会检查：已跟踪的模板文件有本地改动，或存在本地提交时，拒绝更新并提示原因；未跟踪的自定义模板文件不受影响。

v0.1.51 及更早版本使用 `git pull` 更新，nuclei-templates 的合并提交会把浅克隆拉成完整历史（`.git` 可达数百 MiB，并输出大量标签行）。新版本更新后会恢复为浅克隆，但已下载的旧对象要等 Git 自动清理；需要立即释放空间时，删除模板目录后重新运行 `dddd update`。

### 本体下载与替换

本体更新通过 HTTPS 访问本项目 GitHub Release，发行构建目标为 Windows amd64、Linux amd64 / arm64、macOS arm64，无需安装 Git；目标版本须包含对应平台的程序文件，旧版可能不含 macOS 资产。只安装比当前版本更高的稳定版，不自动降级或安装预发布版。

程序会显示当前版本、目标版本和实际替换路径，下载时显示进度条（百分比、已下载大小和速度）。更新后退出，下次运行使用新版本，程序目录须可写。

官方资产名 `dddd-next_0.1.52_windows_amd64.exe` 和 `dddd0.1.52.exe`、`dddd-v0.1.52.exe` 这类名称，升级时会将文件名中的版本号同步为目标版本，保留原有前缀、平台与扩展名；文件名已落后于内部版本时也适用。成功后会显示新的程序路径；该名称已存在文件、目录或符号链接时拒绝升级，不覆盖现有内容。

`dddd`、`dddd.exe` 和其他自定义名称保持不变。脚本、快捷方式或 PATH 中需要固定启动路径时，请使用不带版本号的名称；通过符号链接启动时保留目标文件名，并在原路径更新，以保持链接可用。

自动改名由执行 `upgrade` 的更新器提供；首次从不支持此行为的旧版升级到含修复的版本时，仍可能保留旧文件名，可手动改名一次，之后由新版执行升级时会自动同步。

下载通过 HTTPS 验证服务器证书，并按同一 Release 的 `checksums.txt` 检查文件完整性；这不等同于独立的发布签名。下载、校验或常规替换失败时保留原程序；若极端文件系统错误导致回滚也失败，会明确提示手动恢复。

更新成功后自动清理旧程序，不保留 `.old` 备份。Windows 使用系统自带的 Windows PowerShell 隐藏进程，等待更新进程退出后删除旧文件；清理不会主动提权，程序目录须允许当前用户修改和删除文件。无法启动清理时会明确报错；若新版本已经安装，也会提示旧文件未能清理。此行为从 v0.1.57 的更新器起生效：首次由旧版执行升级时仍按旧版逻辑处理，之前留下的历史文件需自行删除。

### GitHub API 限额

可选配置 `GITHUB_TOKEN` 环境变量或在 `.env` 中填写 `GITHUB_TOKEN=你的令牌`，提高 GitHub API 请求限额；访问本公开仓库无需授予写权限。未配置时匿名访问。

令牌只发送到初始 Release API 请求，不发送到程序 / 校验和下载地址、任何重定向目标，也不写入日志。HTTP 401 通常需要检查令牌，403 / 429 还需检查限额或访问策略。下载连接问题见[代理配置](#代理配置)。

## 测绘 API 配置

复制 [.env.example](../.env.example) 为 `.env`，放在工作目录或程序所在目录，填写所需引擎的凭证：FOFA 使用 `FOFA_EMAIL` + `FOFA_KEY`，Hunter 使用 `HUNTER_API_KEY`，Quake 使用 `QUAKE_TOKEN`。免费 FOFA 账号没有 API 配额。

配置优先级：**进程环境变量 > 工作目录 `.env` > 程序目录 `.env`**。已设置的变量（包括空值）不会被后续文件覆盖，`GITHUB_TOKEN` 也遵循该规则。

`-fofa`、`-hunter`、`-quake` 可单独或组合选择测绘引擎；未指定时使用三者，分别执行原查询。`-limit` 指定每条测绘语句的资产上限，`-fmc` / `-qmc` 为共用同一值的旧别名，0 表示 100。

显式同时使用 `-hunter -fofa` 时，先用 Hunter 执行原查询，再用返回的每个唯一 IP 查询 FOFA，补充端口；不会将 Hunter 的备案语句直接发送给 FOFA。Hunter 原有资产和已取得的补充结果会保留，即使后续查询失败。此模式最多使用 `-limit` 条 Hunter 资产，每个唯一 IP 再查询最多 `-limit` 条 FOFA 资产，可能消耗多次 API 配额；额外指定 `-quake` 时，Quake 仍执行原查询。`-lpm` 继续只走 Hunter 的低感知流程，不触发此联动。

```bash
./dddd -t 'icp.name="某有限公司"' -hunter -fofa -oip -limit 100
```

### FOFA 官方与自建接口

`FOFA_SERVER` 从 **v0.1.48** 起支持，更早版本无法通过此配置更换服务器。

官方 FOFA 无需设置服务器地址：

```dotenv
FOFA_SERVER=
FOFA_EMAIL=你的邮箱
FOFA_KEY=你的官方Key
```

使用自建反向代理或兼容 FOFA 的服务时，填写该服务的基础地址和凭证：

```dotenv
FOFA_SERVER=https://fofa-gateway.example.com/fofa
FOFA_EMAIL=该服务对应的邮箱
FOFA_KEY=该服务对应的Key
```

程序会请求 `https://fofa-gateway.example.com/fofa/api/v1/search/all`。基础地址允许末尾斜杠和路径前缀，不要填写完整搜索接口、查询参数或 URL 内嵌凭证。清空 `FOFA_SERVER` 即恢复官方地址 `https://fofa.info`，同时换回官方邮箱和 Key。每次运行选择一个 FOFA 服务器。

Windows CMD 查询示例：

```bat
dddd.exe -fofa -t "app=\"seeyon\"" -fmc 100
```

Linux shell：

```bash
./dddd -fofa -t 'app="seeyon"' -fmc 100
```

`FOFA_SERVER` 选择接口服务器，`-proxy` 配置访问接口及扫描目标时的网络代理，两者作用不同。此设置仅影响 FOFA，Hunter / Quake 继续使用各自接口。

兼容范围是 FOFA 的 `/api/v1/search/all`：支持 `key`、`email`、`qbase64`、`fields=ip,port,host`、`page`、`size`、`full` 查询参数，以及包含 `error`、`size`、`results` 的 JSON 响应。当前仍要求邮箱和 Key 同时配置，不支持仅 Bearer Token 鉴权或其他返回结构；这类服务需根据接口文档另行适配。HTTPS 验证服务器证书，禁止跨服务器或改变协议的重定向。

查询失败会显示警告；如果已有部分结果，仍继续扫描这些资产。鉴权失败、持续限流和无效返回格式不会被当作正常的零结果。

| 错误 | 检查项 |
| --- | --- |
| HTTP 401 / 403 | 凭证及权限 |
| HTTP 429 | 配额或访问频率 |
| HTTP 404 | 基础地址和路径前缀 |

若自建服务返回内网 IP，需添加 `-ld` 才会保留这些资产；否则仍按原有规则过滤，与 API 是否查询成功无关。

## 输出文件

报告收尾写入失败时，程序会打印错误并返回非零退出码，不再提示成功完成。

每次扫描创建 `output/<时间戳>/` 目录，默认包含 `result.txt` 和 `report.html`。HTML 支持严重度筛选、漏洞详情展开、请求 / 响应复制和指纹资产查看。

终端直接显示已验证的弱口令用户名与密码（含 Nuclei Web 默认登录模板）、Shiro 密钥/模式及 Nuclei 提取值；只有密码的服务省略用户名，空密码显式显示。Redis 等无需认证即可访问的服务单独标记为未授权访问，不以字典中的密码充当有效凭证。FTP 匿名登录单独标记为低危，显示匿名用户名但不将任意匿名口令当作有效密码；此结果不代表已确认文件读写权限。没有结构化关键值时显示简短描述。TXT、JSON 与 HTML 保留完整关键结果，HTML 位于漏洞展开区的“关键结果”中。仅显示扫描器实际取得的内容，不会生成不存在的凭证或提取值。

Nacos 漏洞命中后，会额外向目标服务发送只读请求查询版本，并在结果中显示 `nacos_version`。无法取得有效版本时显示 `nacos_version=unknown`，不使用漏洞描述中的受影响版本代替。查询沿用扫描的代理和超时设置；受控运行时通过宿主授权通道连接。

漏洞卡片头部和指纹资产行各提供一个复制按钮：IP 或 IP:端口目标显示“复制IP”，复制纯 IP；域名或 URL 显示“复制地址”，保留完整地址、路径与查询参数。IPv6 不带方括号和端口。本地打开 HTML 也可使用；浏览器拒绝复制且回退失败时会显示真实失败提示。

### 资产 CSV

```bash
./dddd -t 192.0.2.0/24 -no-poc -csv assets.csv
```

`-csv <文件>` 额外导出资产清单，不替换 TXT / JSON 漏洞结果和 HTML 报告，默认关闭。文件保存在本次 `output/<时间戳>/` 下，不能与其他报告同名或指向输出目录之外。包含主机、IP、端口、服务、URL、标题、指纹、来源和探测状态；没有指纹或漏洞的开放端口也会保留。同一端点的服务信息会合并到其 Web 记录中；导入的历史指纹不会替换本轮测得的状态。CSV 不覆盖已有文件。Windows 下启用 CSV 时，报告路径中的目录名或文件名不能以空格或点结尾。

状态区分 `provided`（用户输入）、`reported`（测绘返回）、`imported`（导入记录）、`open`（端口扫描确认开放）、`service-detected`（服务探测有结果）和 `http:<状态码>`（取得 HTTP 响应）。测绘返回和历史导入不代表本轮已验证存活。CSV 使用 UTF-8 BOM，Excel 可直接打开；公式前缀会转为文本以防表格软件执行公式。

记录在扫描正常结束或 Ctrl+C 收尾时写入；强制杀进程不保证完整 CSV。写入失败会作为报告错误返回，不提示成功。

### 连续端口与开放数量异常

`-fwr` / `-firewall-run-len` 默认 `100`，对连续达到阈值的开放端口段发出告警；`-pmc` / `-ports-max-count` 默认 `300`，对开放端口数超过阈值的主机发出告警。设为 `0` 可分别关闭相应告警。

这两个参数现在只提示异常，**不再删除整段端口或整台主机的扫描结果**。TCP 和 SYN 扫描共用这项处理，保留的端口继续进入服务识别。开启 `-a` 时，审计日志记录 `port-anomaly`、告警原因、阈值及 `action=retained`。

兼容性变化：以前 `-pmc` 会跳过超量主机；现在保留其结果，异常目标的服务识别可能更耗时。仍沿用既有并发、单次探测超时和取消机制；完整扫描总耗时会随端口数量增加。服务识别底层的 fingerprintx 单次调用不支持即时取消，取消后可能需要等待当前探测超时。连续开放、无 banner 或协议未识别都不足以证明端口关闭；本策略防止漏报，不保证消除网络设备代答产生的异常结果。

```bash
# JSON 结果和自定义 HTML 文件名
./dddd -t 192.0.2.1 -ot json -o result.json -ho report.html

# 关闭 HTML（本例为 Linux shell 的空字符串写法）
./dddd -t 192.0.2.1 -ho ''

# 开启审计日志，默认文件名 audit.log
./dddd -t 192.0.2.1 -a
```

`-o` / `-ho` 指定输出目录内的相对文件名；`-alf` 设置审计日志文件名。输入文件的相对路径则始终以运行命令时的工作目录为准。

## 代理配置

扫描使用 `-proxy <URL>` 配置 HTTP / SOCKS5 代理。代理预检查默认关闭，`-pt` 开启，`-ptu` 指定测试地址。

通过中间人代理扫描明确的 HTTP / HTTPS URL 时，可加 `-no-fallback-scheme` 保留输入协议，避免将 HTTP 目标先按 HTTPS 探测、收到代理的错误响应后不再回退。该参数默认关闭；不改变未显式启用时的探测行为。

```bash
./dddd -t http://example.com -proxy http://127.0.0.1:7890 -pt
```

`dddd update` 调用系统 Git，`dddd upgrade`（含 `--check`）通过 HTTPS 访问 GitHub。本体和模板更新均读取 `HTTP_PROXY` / `HTTPS_PROXY` 环境变量，本体更新也遵循 `NO_PROXY`；更新命令不接收扫描用的 `-proxy` 参数。

Windows CMD：

```bat
set HTTPS_PROXY=http://127.0.0.1:7890
```

Windows PowerShell：

```powershell
$env:HTTPS_PROXY="http://127.0.0.1:7890"
```

Linux shell：

```bash
export HTTPS_PROXY=http://127.0.0.1:7890
```
