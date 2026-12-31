<div align="center">
  <img src="banner.svg" width="360" alt="Tastien Server" />

  <h1>塔斯汀一体化运营平台</h1>

  <p>探索人与 AI Agent 协作开发企业级应用的新范式</p>

  <p>
    <a href="../AGENTS.md"><img src="https://img.shields.io/badge/AGENTS.md-E10600?style=flat&logo=markdown&logoColor=white" alt="AGENTS.md" /></a>
    <a href="workflows/verify.yml"><img src="https://img.shields.io/badge/CI%20Checks-26262B?style=flat&logo=githubactions&logoColor=white" alt="CI Checks" /></a>
    <a href="../LICENSE"><img src="https://img.shields.io/badge/License-MIT-23C343?style=flat&logo=opensourceinitiative&logoColor=FAFAFA&labelColor=18181B" alt="MIT License" /></a>
    <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-welcome-23C343?style=flat&logo=git&logoColor=FAFAFA&labelColor=18181B" alt="PRs Welcome" /></a>
  </p>

  <p>
    <a href="../pom.xml"><img src="https://img.shields.io/badge/Java-25-F98037?style=flat&logo=openjdk&logoColor=white&labelColor=18181B" alt="Java 25" /></a>
    <a href="../pom.xml"><img src="https://img.shields.io/badge/Spring%20Boot-4-6DB33F?style=flat&logo=springboot&logoColor=white&labelColor=18181B" alt="Spring Boot 4" /></a>
    <a href="https://www.postgresql.org/"><img src="https://img.shields.io/badge/PostgreSQL-4169E1?style=flat&logo=postgresql&logoColor=white" alt="PostgreSQL" /></a>
    <a href="https://redis.io/"><img src="https://img.shields.io/badge/Redis-DC382D?style=flat&logo=redis&logoColor=white" alt="Redis" /></a>
    <a href="https://www.jooq.org/"><img src="https://img.shields.io/badge/jOOQ-D02030?style=flat" alt="jOOQ" /></a>
    <a href="../src/main/resources/db/migration/"><img src="https://img.shields.io/badge/Flyway-CC0200?style=flat&logo=flyway&logoColor=white" alt="Flyway" /></a>
    <a href="../api/openapi.json"><img src="https://img.shields.io/badge/OpenAPI-4F8328?style=flat&logo=openapiinitiative&logoColor=white" alt="OpenAPI" /></a>
    <a href="https://maven.apache.org/"><img src="https://img.shields.io/badge/Maven-C71A36?style=flat&logo=apachemaven&logoColor=white" alt="Maven" /></a>
  </p>
</div>

---

## 关于项目

**塔斯汀一体化运营平台** 是一个面向企业数字化建设的开源实践项目，旨在探索人与 AI Agent 协作开发企业级应用的新范式。

项目以一体化运营平台为载体，将 AI 协同研发融入产品设计、技术架构与工程交付的全过程，持续探索高质量软件系统的构建方式与演进机制。

## AI 协同研发

业务规则会随组织和职责变化。我们把权限边界写进回归测试，把接口约定保存在版本化契约中。下一次开发者和 Agent 修改业务逻辑时，就能验证哪些行为应当保留。

```mermaid
flowchart TB
    A["团队 · 目标与验收标准"] --> C(["AI Agent · 业务建模与实现"])
    B["仓库 · 业务规则与契约"] --> C
    C --> D["自动化 · 测试与契约校验"]
    D --> E["团队 · 业务验收与评审"]
    E -->|沉淀业务约定| B
    classDef neutral fill:#F6F8FA,stroke:#8C959F,color:#24292F
    class A,B,D,E neutral
    style C fill:#E10600,stroke:#E10600,color:#FFFFFF
```

- **明确模块职责**　[AGENTS.md](../AGENTS.md) 指导 Agent 判断业务归属，[架构测试](../src/test/java/com/tastien/ArchitectureTest.java)持续检查模块之间的依赖。
- **自动验证改动**　[持续集成](workflows/verify.yml)使用 PostgreSQL 和 Redis 运行集成测试，检查授权行为、接口契约与应用打包结果。评审者据此判断改动是否符合业务预期。
- **前后端独立演进**　接口变化时，Agent 按[导出 Skill](../.agents/skills/export-openapi/SKILL.md)更新[版本化快照](../api/openapi.json)。前端按需采用新版本，双方通过联调确认实际行为。

## 快速开始

### AI 安装

在后端仓库中将这段提示交给 Agent。

```text
请阅读 AGENTS.md 和 .github/DEVELOPMENT.md，检查 JDK 25 环境并运行基础测试。
列出启动服务还缺哪些依赖或配置。保留现有密钥，未经确认不要连接或迁移已有数据库。
```

### 手动安装

准备 JDK 25，在仓库根目录使用自带的 Maven Wrapper 运行基础测试。

```bash
./mvnw verify
```

启动服务还需要 PostgreSQL、Redis 和 IAM 密钥。请按[本地开发指南](DEVELOPMENT.md)完成配置。启动时会自动执行数据库迁移，使用旧库前请先备份并阅读[升级说明](DEVELOPMENT.md#平台基础权限初始化)。

## 参与共建

与开发者和 AI Agent 一起，探索项目建设的更多可能。

[前端项目](https://github.com/oljc/tastien-web) · [接口契约](../api/openapi.json) · [贡献指南](CONTRIBUTING.md) · [AI 协作规范](../AGENTS.md)

## 开源许可

本项目基于 [MIT License](../LICENSE) 开源。

> [!CAUTION]
> 本项目仅用于技术研究、学习交流与开源实践。  
> 相关品牌名称、商标及视觉资产的权利归相应权利人所有，MIT License 不包含对第三方品牌资产的授权。

---
