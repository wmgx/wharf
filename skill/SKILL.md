---
name: wharf
description: 用 wharf CLI 管理服务器、服务、域名、网关、备份和告警。适用于部署、排障、监控和维护。
---

# Wharf

用 `wharf` 操作，用户在页面查看。服务器（server）运行 agent，服务（service）是 Compose 项目，网关（gateway）是入口，路由（route）把域名经网关连到服务。

## 守则

1. 需要精确字段或查错误码时用 `--json`（非终端自动输出紧凑单行 JSON，普通命令和参数错误各输出一份）。只看摘要、跟随日志或实时输出时用默认文本模式更省上下文；查大列表优先配 `--fields`、`--page-size`、`--changed` 或 `-q`。
2. 先用 `wharf commands <命令前缀>` 查 `effect` 和 `flag_variants`。对 `plan` 操作，先省略 `--apply` 生成计划。执行计划或 `--apply` 会立即提交变更，先用 `wharf plan show <计划ID> --json` 查看影响并取得授权。
3. 删除、覆盖、开放公网等需要确认时，把 `needs_confirm` 或错误 `details` 给用户看。获准后逐项加 `--confirm <地址>`。
4. 出错看 `code`、`message`、`hint`、`suggest`。按原因处理，避免重复提交同一变更。
5. 保护令牌和密钥。应用密码存入 `secret`，用 `[[NAME]]` 引用，文件挂载用 `[[FILE:NAME]]`。避免在对话、仓库和日志里留下明文。
6. `direct` 写操作会直接执行，即使省略 `--apply`。先用同组的 `show`、`list`、`get` 或明确说明为只读的 `--dry-run` 核对对象与影响，再取得授权。遇到带标志才写入的命令，先用 `wharf schema <命令路径>` 核对参数说明。改动可加 `--reason '<原因>'`，计划可加 `--note '<备注>'`。
7. 宿主机执行、清理、基线调整、升级等操作先说明影响并取得授权。宿主机操作还需要令牌有 `host` 权限且服务器打开相应能力。
8. `--port`、`--path` 替换整个列表。单独增删用 `--add-port` / `--rm-port` 或 `--add-path` / `--rm-path`。
9. 计划结果里的 `notes` 会自动带出涉及服务、路由、网关和服务器的公开备注及生效决策，修改前先核对。排查完故障记 `wharf kb incident add`，关键取舍记 `wharf kb decision add`，排障解法沉淀到 `wharf kb hint add`，结束会话写 `wharf kb handoff add`；跨服务通用约定用 `wharf note --append` 记入全局备忘。

退出码：`0` 成功，`1` 出错，`2` 需确认，`3` 计划过期（重新 plan），`4` 部分失败。
`server exec` 和 `service exec` 会立即运行远端命令，并透传远端退出码，包括 JSON 模式。排障先用 `wharf server host-units s1 --json` 或 `wharf service show app --json` 确认目标和状态。需要保留目录、变量和后台程序时用 `wharf session`，先 start 再 run，超时后用 read 和返回的 cursor 继续读取。

## 登录和状态

支持 `wharf login --url <控制面地址> --browser`（支持 `--perms`/`--expires`/`--from`/`--services`/`--max-uses`，终端核对授权码和控制面公钥指纹后由浏览器批准并加密回传），或在页面“设置 → 访问令牌 → 接入 CLI / AI”复制登录命令。用 `wharf ops whoami --json` 核对 `cli_build` 和 `core_build`，再按需执行 `wharf ops self-update`。该命令会立即更新本机 CLI 和已安装的 Skill。

```bash
wharf brief --json
wharf status --summary --json
wharf note --json
wharf ops whoami --json
```

会话开局优先用 `wharf brief`（默认文本最省上下文，需解析字段时加 `--json`）一次拿到控制面状态、服务器、需关注服务、待处理事项、最近执行、未关闭交接和全局备忘；查总览优先用 `brief` 或 `status --summary`/`--brief`，少拉全量 `status --json`。全局备忘用 `wharf note` 查看或 `--append` 追加；事故/决策/交接/错误提示查 `wharf commands kb`。

## 查服务和服务器

```bash
wharf service list --fields name,status.summary
wharf service show app --json
wharf server list -q
```

- 全局管理员用 `wharf ops account list --json` 查账号，`wharf ops account permissions <账号>` 查实测权限点位。免密钥关联时请用户核对账号或项目，在对应的 Cloud Shell 运行打印的命令。省略 `--wait` 只打印命令，加上则每 5 秒检测，最多 10 分钟。删除前先用 `wharf ops account revoke-command <账号>` 获取撤销命令，删除本地账号不会收回云端授权。
- 阿里云用 `wharf ops account connect aliyun --server <名> --allow power,firewall --wait`（按点位授权，支持 `power`/`firewall`，省略保持现有权限，首次默认仅查看），`wharf ops account check <账号> --json` 查权限。云防火墙和电源（阿里云、Google Cloud 共用）：先 `wharf server firewall <名> list`，再用 `add --protocol tcp --port <端口> --source <网段> [--policy allow|deny]`、`edit <规则 choice>` 或 `rm <规则 choice>`（多组/VPC 加 `--group <组 choice>`）；组织/文件夹策略只读，多实例或高危标 lockout 需 `--confirm`，观察 90 秒，可用 `wharf server firewall <名> confirm|rollback <执行编号>` 提前结束或撤回。电源用 `wharf server power <名> status|start|stop|reboot`，控制面禁关机，重启中断先查执行记录不重发；GCP 临时公网 IP 关机预警，开机 IP 变化只生成 DNS 修正计划不自动执行。
- Google Cloud 关联或调整权限用 `wharf ops account connect gcp --server <名> --allow power,firewall,ip,create --wait`（按点位授权，省略保持现有权限，首次默认仅查看）。关联成功后原名替换同项目旧密钥，旧密钥账号可继续用，勿索取密钥。`wharf server cloud list <账号> --json` 查项目和关联实例，`wharf server cloud options <账号> [--zone <可用区>] --json` 查配置。购机用 `wharf server cloud create <账号> <名称> --zone <可用区> --machine-type <机型> --subnet <子网>`，换公网 IPv4 用 `wharf server cloud rotate-ip <账号> <实例> --zone <可用区> [--address <空闲静态地址名>]`。先看计划，明确费用和中断影响后再确认。换绑会保留原地址，操作中断后先查云端，避免重复付费。

查列表优先用 `--fields`（隐含 JSON，逐项取字段）、`--page-size`（分页）、`--changed`（只看相对上次的变化）或 `-q`（每行只输出主键，计划和执行只输出 ID，等待静默）。`-q` 与 JSON、筛选字段、分页和游标互斥。

## 部署和回滚计划

```bash
wharf up ./app --json
wharf deploy ./app --server s1 --port http=8000 --json
wharf service deploy app --server s1 --image nginx:stable --port http=80 --json
wharf service deploy app --server s1 --compose ./compose.yml --port http=:8080 --json
wharf service show app --json
wharf service history app --json
wharf service rollback app --json
```
代码仓库根目录带 `wharf.toml` 时优先用 `wharf up [目录]`（只读指定目录、不向上递归），一条命令打包源码并生成同时含服务和路由的计划；默认只预览，加 `--apply` 执行（高危变更仍须 `--confirm`），部署成功后自动执行发布验收（可在 `wharf.toml` 的 `[links]` 声明关联、`[verify]` 配置路径/状态码/关键字/超时，加 `--no-verify` 跳过；验收失败不自动回滚并给出可直接运行的回滚命令，且退出码 1 / `deploy_succeeded: true` 与部署失败退出码 4 区分），未写字段保持线上现值并在预览列出（来源切换时显眼提示并单独列出将清空字段），删域名只提示不自动删线上路由，清单域名若已被非本服务普通路由占用直接返回 Conflict 不生成计划，环境变量与 `build.build_args` 均禁止明文密钥（密钥只能写 `[[NAME]]` 引用或 `build.build_secrets`）。新项目用 `wharf up --init` 生成配置，已有本机源码服务用 `wharf up --init --from <服务>` 反向生成（绝不写密钥明文，不覆盖已有文件）。字段说明查 `wharf schema wharf_manifest`。
其余三个部署示例按来源选一个。本机目录可加 `--detect-only` 离线识别语言、包管理器（`npm`/`pnpm`/`yarn`/`bun`/`pip`/`uv`）、Dockerfile 和默认端口；源码构建支持 `--build-arg`、`--target`、`--build-secret`（敏感构建凭据勿放 `--build-arg`）、`--push-to`（构建后推送到镜像仓库）以及 `wharf service rebuild <名> --no-cache`。Compose 的容器端口写在文件里，`--port` 只填宿主机端口。
更新已有服务时只传要调整的参数。执行后检查 `service show` 和日志，回滚可用 `--to <部署记录ID>` 指定版本。
本机目录构建的服务可用 `wharf service pull-code app --to ./app --json` 拉回源码；Git 源码服务可用 `wharf service deploy-hook app --json` 查看或 `--on` 开启推送自动重建。
自动更新用 `wharf service auto-update app --on`（可选 `--policy digest|patch|minor`，有卷服务加 `--allow-stateful` 并支持 `--backup-before-update`）。

`wharf service restart app --json` 会立即重启指定服务，省略 `--apply` 也会执行。先用 `wharf service show app --json` 和 `wharf inspect refs service/app --json` 核对运行状态和依赖，再获准重启。

## 计划、执行和等待

```bash
wharf plan --json
wharf plan -f app.toml --partial --target service/app --json
wharf plan list --pending --json
wharf plan show <计划ID> --json
wharf run show <执行ID> --json
wharf wait service app --json
```

局部意图文件用 `--partial`；完整意图会让未列出的对象进入删除计划。可重复传 `--target <类型>/<名称>` 在控制面按依赖闭包裁剪计划（自动带入的依赖会标明原因，仍走乐观锁与高危确认）；计划结果含 `impact_scope`（重建/中断服务、受影响域名、下游关联服务，`--brief` 下一行汇总）。用 `wharf plan validate app.toml --json` 离线检查文件。

核对 `plan show`（含 `preflight` 空跑校验，`will_fail` 阻断执行、`may_fail`/`unchecked` 不阻断）并取得授权后执行 `wharf apply <计划ID> --json`，它会立即启动执行。随后用 `run show` 和 `wait service` 检查结果。
高风险变更可加 `--confirm-within <30s..=1800s>` 开启带保险执行（完成后需 `wharf run confirm`，超时或断线自动回滚，状态查 `wharf run armed`）；锁冲突可加 `--wait-lock <秒>` 排队并用 `wharf run queue` 查看。
`wharf undo --list` 列出记录，`wharf undo --status [run_id]` 查状态。`wharf undo [run_id]` 默认预览，加 `--apply` 执行。省略编号会逐次撤回尚未撤销的原执行，遇到冲突或不可逆变更就停下。指定撤销执行的编号可恢复。`wharf diff [起始] [结束]`（支持 `2h`、日期时间、执行编号，默认 24 小时前 → 现在，可用 `--service`/`--server`/`--route` 收窄）只读对比期望配置变更与关联执行记录，缺历史的对象标为无历史；`wharf service file diff <服务> [路径]`（支持 `--from`/`--to` 部署编号）对比托管配置文件在两次部署间的脱敏统一 diff。控制面升级前先 `wharf ops upgrade --dry-run` 体检，异常时可用 `wharf ops core rollback --dry-run` 预览回滚。

## 域名和排障

```bash
wharf route add app.example.test --service app --json
wharf doctor app.example.test --json
wharf service logs app --since 1h --errors --json
wharf route logs app.example.test --status 5xx --since 1h
wharf gateway logs gw --access --host app.example.test --since 30m
wharf server logs s1 --errors --json
wharf ops core logs --since 1h --errors --json
```

`verify` 一次性逐项验收容器运行与健康、端口、网关到上游、DNS、HTTPS、门禁生效及指定路径（支持重复 `--path`/`--status`/`--keyword` 与 `--timeout`，默认 60s，可取消，只探测目标服务自有端口与已登记域名且不跟随外部跳转；有失败或无法判断时退出码 1、不自动回滚并给出回滚命令）。`doctor` 按解析、HTTPS、网关、上游和容器定位首个故障；`route explain` 不发真实请求，按真实渲染顺序只读推演单条请求的命中规则（停用、封禁/白名单、限速、方法/路径、跳转/重写、门禁、主备与上游）与最终去向（敏感请求头值与查询参数不写日志、不回显）。`status` 的 `issues` 列待处理事项，按各项的 `hint` 排查。

来源 IP 排行的 `protected_reason` 会标出受保护地址，`route ban add` 和重新启用封禁时会拦截受管服务器公网 IP 和可信代理，核实影响后才能用 `--force` 覆盖。IP 规则下发失败会自动补发。

后台体检会从其他服务器复核连接失败，只有控制面不通时看 `probe_vantage`，同入口至少三个域名同时故障或恢复会合并推送。服务器恢复后有十分钟宽限，分散扫描导致的 401/403 默认进每日汇总，`ops task add/set --notify-after 1..10` 可调整连续失败次数（间隔不超过十五分钟默认三次，其余一次，手动运行不计）。

## 按需查命令
- 定时跑服务动作用 `wharf ops task add quota --action app/usage --arg 'id=[[USER_ID]]' --notify-field remaining --schedule '0 9 * * *' --json`。只支持非文件动作，需要 `apply` 和 `use`。密钥只传引用。`--notify-field` 可重复，选字段后每次定时成功都推送脱敏值。用 `ops task set` 的 `--clear-args`、`--clear-notify-fields` 清空。写动作创建、修改和手动运行另需 `admin`，禁止补跑，结果未知时先核实，别自动重发。
- 要使用服务本身的功能，先跑 `wharf x`，再用 `wharf x <服务>` 看动作和默认值，用 `wharf x <服务> <动作> --help` 看参数。上传时给文件参数传本机文件路径，下载默认用应用文件名，`-o <路径>` 指定保存位置，`-o -` 写到标准输出，覆盖已有文件需加 `--force`。写动作直接生效，先核对并取得授权。只选 `use` 的令牌只能调用动作，不附带 `read`；`admin` 已包含 `use`，`exec` 不包含。动作能取到所绑定面板里任意用户的连接地址，保护好结果，不要公开或缓存。
- 用 `wharf commands <前缀>` 查参数和权限，尽量缩到相关命令；标有 `apply_args: true` 的命令共享顶层 `apply_args` 计划参数。加 `--usable` 可按当前令牌筛选；单查一条命令用 `wharf schema <命令路径>` 更省上下文。
- 用 `wharf schema service deploy` 查命令完整说明，用 `wharf schema service_view --paths --json` 查返回字段。类型与命令同名时，查命令用 `wharf schema --command plan`。
- 服务文件、环境变量、声明关联（`service link`，仅用于提示、不改变启停顺序且零重建）、监控、纳管和高级部署查 `wharf commands service`，可缩到 `service files`、`service env`、`service link`；边缘应用（含 `edge env`/`edge route`/`edge cron`/`edge split`/`edge logs`/`edge quota`、`--branch`/`--upload-only`/`--build-image`）查 `wharf commands edge`；任务、产物、脚本任务 `/data` 文件（`ops task files`/`download`/`upload`）、脚本任务换机迁移（`ops task set <名> --server <目标机>` 会直接执行迁移，加 `--dry-run` 只看计划，跳过迁移 `/data` 需加 `--no-migrate-data --confirm task/<名>`）以及脚本任务 `/data` 定时备份与恢复（`ops task backup enable/disable/list/run/ls/extract/diff/keep/unlock`、`ops task restore <名> <快照> --confirm task/<名>`，走计划并默认先为当前 `/data` 留快照）查 `wharf commands ops task`。
- 证书、Caddy、网页脚本注入（`route inject`，需网关镜像 `2.11.9-14+` 和 `admin`）、路由推演（`route explain`）、防护（`route guard`）、请求响应头（`route headers`）、按域名错误页（`route error-page`）、上游/流量/CORS/well-known（`route upstream`/`traffic`/`cors`/`well-known`）、来源 IP 封禁（`route ban`）、临时敲门放行（`allow-me`）、临时停用（`route disable`/`enable`）、删服务域名处理（`service rm --routes`）、临时分享（含密码/限次/续期/一键清理）和门禁（含按域名会话时长 `--session-max-age`、敏感后台二次认证 `--step-up`、OIDC 公开客户端/自定义 claims、代登录定期巡检 `--check-every`）查 `wharf commands route`；组网、连接、门禁密钥/临时通行证（`network gate key` / `network gate pass`）、普通门禁账号与通行密钥应急管理（`network sso user` / `network sso user passkey list|rm`）、门禁/OIDC 签名私钥轮换（`network sso rotate-keys`）、OIDC 运维（`network sso oidc` / `logs` / `rotate` / `revoke`）和代登录运维（`network sso test --file`/`--all`、`network sso refresh`）查 `wharf commands network`，如 `wharf schema network sso oidc`；纯 DNS 记录、解析导入和换根域名查 `wharf commands network dns`。
- 全集群证书看板查 `wharf commands network cert`，入口 ACME 和自带证书查 `wharf commands gateway`。
- 备份、迁移和清理查 `wharf commands data`。用 `wharf schema data backup restore` 查恢复参数，用 `wharf data backup list app --json` 和 `wharf data backup diff app --snapshot <快照ID> --json` 核对快照和影响。恢复命令在确认参数满足后会立即停服务并恢复数据。恢复或删除数据前先向用户取得确认。导入、导出和意图校验查 `wharf commands plan`（`export` 含脱敏后的定时任务，但 `plan -f` 不修改任务）。
- 通知、告警、Webhook、令牌（支持 `--perms summary` 极低权限摘要、`--max-uses` 限次自动销毁、`ops token rotate --grace 24h` 双值平滑轮换）、私有镜像仓库凭据（`ops registry`）和控制面维护查 `wharf commands ops`，可缩到 `ops notify`、`ops alert`、`ops webhook`、`ops token`、`ops core`（控制面健康与存储状态查 `ops core status`；控制面静态凭据主密钥 `secrets.key` 在线轮换用 `ops core rekey`，区别于通信签名公钥轮换 `ops core rotate-key`）。
- 资源曲线、日程表（`inspect schedule`）、审计、引用、拓扑和容量疏散查 `wharf commands inspect`（如 `wharf inspect capacity --evacuate s1 --json`）。新建服务选机用 `wharf server recommend --json`。只读盘点零流量域名、低占用服务、闲置云 IP、未引用密钥、无主数据和旧镜像用 `wharf waste [--days 30] [--category domain,service,cloud_ip,secret,data,image] --json`（数据不足不判为闲置，不自动清理）。
- 宿主机程序启停、精细化清理、单镜像点删与全机监听端口表查 `wharf commands server`（如 `server ports`、`server image ls/rm`、`server prune --dry-run`、`server host-unit`；关键系统服务受保护禁止启停）。
- 全局配置用 `wharf config list` 或 `wharf config get <键>` 核对；`wharf config set <键> <值>` 和 `wharf config unset <键>` 会立即修改全局配置；专用模板查 `wharf commands config defaults`。
- 应用配方查 `wharf commands recipe`：用 `wharf recipe extract <服务> --dry-run --json` 从已跑通服务提炼脱敏蓝图（绝不保存明文密钥或真实域名），`wharf recipe export/import` 读写中立 TOML，`wharf recipe deploy <配方> --server <机器> --name <新服务> --var ... --secret ... --json` 生成标准部署计划。
- 公共服务（SMTP / S3 / 共享 Postgres / 共享 Redis / 统一大模型出口 LLM 登记、绑定受控密钥、用量统计 `pubsvc usage` 与解绑回收）查 `wharf commands pubsvc`；删服/解绑默认回收账号留库留桶，清空持久化数据需显式加 `--purge-public-data`。
