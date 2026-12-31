# 参与贡献

欢迎提交可复现的问题和 Pull Request。涉及权限时，请说明测试账号的角色、任职范围以及预期的允许或拒绝结果。请移除请求中的凭据和个人信息。

<details>
<summary>运行集成测试</summary>

```sh
./mvnw -Pintegration verify
```

集成检查需要测试用 Redis。PostgreSQL 使用 Docker/Testcontainers，或按[测试配置](../src/test/java/com/tastien/PostgresITSupport.java)连接独立测试库。切勿指向生产库。

</details>

<details>
<summary>发布前同步菜单组件和图标</summary>

从前端仓库根目录执行以下命令，更新后端用于校验的[目录快照](../src/main/resources/platform-catalog.json)。仅核对时执行第二条即可。

```sh
node scripts/platform-catalog.mjs ../tastien-server/src/main/resources/platform-catalog.json
node scripts/platform-catalog.mjs ../tastien-server/src/main/resources/platform-catalog.json --check
```

日常构建读取各自仓库内的文件。

</details>

## 反馈与审查

先查已有 Issue。用虚构门店与测试身份复现，附上 JDK 版本、迁移版本和脱敏后的 HTTP 状态码。请围绕行为与证据讨论，尊重不同经验的参与者。不要公开漏洞细节、登录凭据、真实成员资料或整份配置。漏洞请按[安全报告指南](SECURITY.md)私下反馈。

每次 PR 聚焦一个行为。注明验证命令和未覆盖的场景，涉及授权时同时覆盖允许与拒绝路径。使用 Agent 时请遵循 [AGENTS.md](../AGENTS.md)。

## 检查与协作

[CI](workflows/verify.yml) 验证 PR、合并队列、main 推送和手动运行。新 PR 提交取消同一 PR 的旧运行。纯说明文档 PR 保留检查结果并跳过应用构建。后端用一次 Maven verify 完成格式、架构、单元与集成测试，核对实时导出的 OpenAPI、数据库结构及 JAR 边界。CI 使用 Redis 服务容器和 Testcontainers PostgreSQL，机器必须可运行 Docker。更新 Redis 时从 Docker Hub 官方镜像核实多平台摘要并随 CI 配置一起更新。变更契约须先升级版本并重新导出。

交接 API 时给出标签、快照 SHA-256、破坏性变化和迁移方式。前端按指定版本运行 `pnpm api:types <快照路径> --check`。分别记录后端导出、前端采用和真实请求联调结果。

仓库内 PR 初次打开时，根据 `feat:`、`fix:`、`docs:` 标题前缀添加标签，支持括号内的范围。Fork PR 和改名后的标签由评审者核对。请在合并前写清兼容性、迁移步骤与验证范围，标签决定[发布说明分组](release.yml)。

## 发布与验证

1. 确认 main 检查通过，完成兼容性与授权审查。从 main 已包含的提交新建并推送受保护的稳定标签 `vX.Y.Z`。应用版本取 `pom.xml` 的项目版本，交付可执行 JAR 和许可证。独立的 `api-vX.Y.Z` 取 `api/openapi.json` 的 `info.version`，只交付自包含快照、许可证和校验和，不占用 Latest。
2. [Release](workflows/release.yml) 复用 CI，跳过依赖缓存，在独立作业中按产物 ID 下载和复验，自动生成说明并发布。应用附 CycloneDX 依赖清单。Actions 中转文件保留 7 天，正式文件从 Release 下载。不要移动已发布标签。失败时先核对运行日志和残留草稿，在 Actions 中重跑失败的发布。移动或删除标签不会重新发布。已发布版本的修复使用新版本。
3. 下载同一版本的全部附件后运行 `shasum -a 256 -c SHA256SUMS`。启用来源证明时，先运行 `gh attestation verify SHA256SUMS --repo OWNER/REPO` 并核对来源仓库、工作流和标签。校验和单独使用只能发现内容变化。

## 维护者首次配置

- 将 Actions 默认权限设为只读，允许工作流声明所需的作业权限，要求外部 Action 固定完整提交 SHA。PR 构建不需要密钥。仅发布作业需要写内容及签发证明的权限。启用 Issues 并保留 bug、enhancement、documentation、dependencies 标签。
- 开启依赖图、Dependabot 告警和安全更新。公开仓库运行依赖差异审查，私有仓库需有 GitHub Code Security 或相应高级安全授权，并设置仓库变量 `DEPENDENCY_REVIEW=true`。审查阻断新增高危及以上漏洞。若设置页提供 Maven 自动依赖提交，建议开启以覆盖解析后的传递依赖。核对依赖图后再确认覆盖范围。
- 为 main 设置 Ruleset，要求 PR、评审核准、解决讨论、禁止强推和删除。首次运行后选择 GitHub Actions 的 `verify` 和已启用的 `dependencies` 为必需检查。启用合并队列时验证 merge_group 结果。
- 为 `v*` 和 `api-v*` 配置生效的标签 Ruleset，限制创建者为发布维护者，另设禁止更新与删除的规则。无保护时发布会失败。公开仓库默认生成来源证明，私有仓库需 Enterprise Cloud 并设置 `ATTESTATIONS=true`。可按可用性开启不可变发布、私密漏洞报告、密钥扫描及推送保护。

## For contributors

Include the affected role, store scope, expected behavior and checks run. Redact personal data and credentials. Keep vulnerability details out of public issues.
