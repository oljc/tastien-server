---
name: export-openapi
description: 在 Tastien Server 的公开 API 契约变化时，从集成测试导出、审阅并校验版本化 OpenAPI 快照；仅内部实现变化时不使用。
---

# 导出和校验 OpenAPI 快照

在服务端仓库根目录执行。先确认 JDK、独立测试数据库和 Redis 就绪，环境说明见 [本地开发指南](../../../.github/DEVELOPMENT.md)。

1. 确认本次变更涉及的路径、操作和模型，按仓库版本约定更新契约版本。先区分 `api/openapi.json` 的用户改动和本次工作，不覆盖归属不明的改动。
2. 先运行 `./mvnw -Pintegration verify`。若快照比较失败，查看 `target/openapi.json` 与 `api/openapi.json` 的语义差异。区分预期修改、意外修改和破坏性变更；不要手改快照。
3. 确认差异属于本次改动后，执行 `./mvnw -Pintegration -Dcontract.update=true verify` 写回快照，再运行一次不带更新参数的 `./mvnw -Pintegration verify`，防止把「已生成」误认为「已通过校验」。
4. 交接时记录 `info.version`、快照路径、SHA-256、受影响的路径或操作，以及实际验证结果。发布、提交、下游采用和联调不包含在导出动作里。
