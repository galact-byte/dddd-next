- Spring Env 未授权访问不再直接沿用模板等级：根据响应中实际暴露的配置值评估，识别到未脱敏密码、Token 或密钥时判为高危，内部服务及连接配置暴露判为中危，仅基础或脱敏信息时保留低危。覆盖普通 Spring Env、路径绕过及相关厂商 Env 模板。
- 终端和报告附带评级依据与字段名，不额外打印敏感值。空值、脱敏值和配置占位符不作为明文凭据；`PWD`、`OLDPWD` 按目录处理，避免误判为密码。响应缺失、截断或无法解析时会注明沿用模板等级。

敏感值暴露不代表已验证凭据有效或完成后续利用，评级仍需结合业务影响复核。`-severity` 仍按扫描前的模板等级筛选；专项检查可使用 `-poc springboot-env`，不要叠加严重度过滤，以免规则在执行前被排除。

可通过 `dddd upgrade` 升级，也可在本页下载对应平台的程序。详细判定规则见[使用指南](https://github.com/galact-byte/dddd-next/blob/v0.1.60/docs/usage.md#spring-env-风险等级)。

完整变更：[v0.1.59...v0.1.60](https://github.com/galact-byte/dddd-next/compare/v0.1.59...v0.1.60)
