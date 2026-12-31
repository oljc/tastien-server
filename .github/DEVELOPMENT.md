# Tastien Server 本地开发

[返回项目首页](README.md)

## 快速开始

使用 **JDK 25** 和仓库自带的 Maven Wrapper 即可运行基础检查。

```sh
./mvnw verify
```

启动完整服务还需要 PostgreSQL、Redis 和 IAM 密钥。首次运行请展开下方步骤，已有环境可直接[启动服务](#日常启动)。

> [!WARNING]
> 启动时 Flyway 会自动迁移数据库。旧库跨越 V7 升级前，请先备份并阅读[平台基础权限初始化](#平台基础权限初始化)，避免失去管理员访问权限。

<details>
<summary><strong>首次准备</strong> · macOS / Homebrew</summary>

**1. 启动依赖**

用 Homebrew 安装 JDK 25、PostgreSQL 和 Redis，并将数据库和缓存作为本机服务启动。

```sh
brew install openjdk@25 postgresql@19 redis
brew services start postgresql@19
brew services start redis
```

首次配置空实例时，用 PostgreSQL 管理员创建专用登录角色和开发库。下列命令使用 Homebrew 初始化集群时的 macOS 用户，并交互设置角色密码。已有 `tastien` 角色和库时，沿用现有开发凭据。

```sh
pg_bin="$(brew --prefix postgresql@19)/bin"
"$pg_bin/createuser" --pwprompt tastien
"$pg_bin/createdb" --owner=tastien tastien
"$pg_bin/psql" -h 127.0.0.1 -U tastien -d tastien -W -c 'select current_database();'
redis-cli -h 127.0.0.1 ping
```

**2. 配置数据库密码**

在后端目录从[示例文件](../config/application-local.example.yaml)创建本地配置，再编辑 `config/application-local.yaml`，填入刚设置的角色密码。已有配置时直接编辑。该文件已被 Git 忽略。

```sh
(umask 077; cp -n config/application-local.example.yaml config/application-local.yaml)
```

**3. 准备开发密钥**

配置中的 `iam.keys` 指向持久开发密钥目录。已有开发库时请使用与该库配套的密钥。新建库时安装 Node.js（`brew install node`），将 [Tastien Web](https://github.com/oljc/tastien-web) 放在与本仓库同级的 `tastien-web` 目录，再用它的 IAM 工具生成一次密钥。

```sh
mkdir -p .local
node ../tastien-web/scripts/iam.mjs init .local/iam-keys v1
```

</details>

### 日常启动

在后端仓库根目录执行。脚本通过 Homebrew 定位 JDK 25，再用 Maven Wrapper 启动 Spring Boot 的 `local` 配置。

```sh
./scripts/dev
```

在另一个终端检查服务，确认响应中的 `status` 为 `UP`。

```sh
curl -fsS http://127.0.0.1:8080/actuator/health
```

按 Ctrl+C 停止后端。PostgreSQL 和 Redis 继续由 Homebrew 管理。

<details>
<summary>连接地址、环境变量与 Docker Compose</summary>

| 配置 | 本地默认值 | 环境变量 |
| --- | --- | --- |
| 前端来源 | `http://localhost:5176` | `IAM_ORIGIN` |
| PostgreSQL | `jdbc:postgresql://127.0.0.1:5432/tastien` | `DB_URL` |
| 数据库角色 | `tastien` | `DB_USER` |
| Redis | `127.0.0.1:6379` | `SPRING_DATA_REDIS_HOST`、`SPRING_DATA_REDIS_PORT` |
| 开发密钥目录 | `.local/iam-keys` | `IAM_KEYS` |

`SPRING_DATASOURCE_PASSWORD` 可覆盖文件中的密码。若使用 `DB_PASSWORD`，请移除本地配置中的密码项，以便继承默认配置。

也可使用 [compose.yaml](../compose.yaml) 启动依赖。先设置 `DB_PASSWORD`，确认 5432 和 6379 端口空闲，再运行 `docker compose up -d`。

</details>

## 平台基础权限初始化

<details>
<summary>本地管理员、内置角色与 V7 升级步骤</summary>

**新建本地库**

仅启用 `local`、服务绑定 `127.0.0.1` 且 JDBC 直连本机（`localhost` 或 `127.0.0.1`，无附加参数）时，启动会为开发库首次创建 `tastien`，授予总部身份和 `SUPER_ADMIN`。同名账号不会重置密码、重新启用或追加权限。可用 `IAM_LOCAL_ADMIN_ENABLED=false` 关闭初始化。开发库含预设账号，请与其他环境隔离。

**内置角色**

| 角色 | 初始授权 |
| --- | --- |
| 超级管理员 `SUPER_ADMIN` | 默认显示「成员与组织」「角色与菜单」 |
| 平台运营 `PLATFORM_OPERATOR` | 仅有会话所需的基础权限，无菜单、无业务授权 |

开户不自动授予角色。总部超级管理员可为其他总部任职分配或撤回平台运营，单独配置菜单和操作权限。权限保存立即生效。高风险权限变更和任职角色分配须由操作者二次确认，变更前后内容记入操作日志。

[操作日志](../src/main/java/com/tastien/session/OperationLogController.java)默认保留 180 天。

**旧库升级至 V7**

[V7 迁移](../src/main/resources/db/migration/V7__builtin_roles.sql) 会移除旧内置角色及其绑定，不自动提权。

1. 备份数据库，准备已审核、有效且无预设到期时间的总部任职 UUID。
2. 首次启动传入 `--iam.platform-admin.identity-id=<任职 UUID>`，授予成功后移除参数。
3. 确认超级管理员能登录并打开两个管理入口，再按需重新分配角色。

</details>
