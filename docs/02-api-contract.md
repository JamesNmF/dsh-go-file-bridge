# DSH-Go 局域网受控文件桥梁：HTTP API 与双端通信契约

- **文档版本**：v1.0
- **协议版本**：`v1`（所有路径均以 `/api/v1` 为前缀）
- **前置基线**：严格遵循 [01-security-architecture.md](01-security-architecture.md) 中定义的四域信任模型、7 层 NTFS 路径守卫、证书指纹钉扎与审计日志规范。
- **适用范围**：Windows 受控文件桥梁（`bridge-win`）服务端实现与 Android `dsh-go` 原生插件（`plugin-dshgo`）客户端实现。

---

## 1. 传输层与全局通用约定

### 1.1 传输安全与网络边界
1. **强制 HTTPS**：服务端仅提供 TLS 1.2 及以上加密监听，不提供明文 HTTP 端口。
2. **证书指纹钉扎**：客户端发起任何请求（含 `/health`、`/pair`）前，必须在 TLS 握手校验中提取对端证书 DER 编码的 `SHA-256` 指纹（64 位小写十六进制），并与配对时记录的指纹做常量时间比对；不一致时立即中止连接，严禁退化为跳过证书校验。
3. **私网源地址过滤**：服务端在 TLS 握手后立即校验客户端 `peer_ip`，非 RFC 1918 私网地址或不符合子网约束的请求直接返回 `403 SUBNET_FORBIDDEN`。

### 1.2 编码、路径与时间规范
- **字符编码**：所有 JSON 请求体与响应体均为 `UTF-8`（无 BOM），`Content-Type: application/json; charset=utf-8`。
- **时间戳格式**：统一使用带本地时区偏移与毫秒精度的 RFC 3339 字符串，例如 `2026-12-12T10:55:01.204+08:00`。
- **相对路径格式**：接口中所有 `path` / `rel_path` / `saved_path` 统一使用正斜杠 `/` 分隔、无前导 `/` 的相对路径（例如 `2026-11/部门报销明细.xlsx`）。
- **URL 与请求头中文编码**：当路径或文件名出现在 URL Query 或 HTTP Header 中时，必须先进行 UTF-8 Percent-Encoding（RFC 3986），服务端解码后再送入 7 层路径守卫校验。

### 1.3 桌面端配对载荷格式（二维码 / 手动复制串）
桌面端点击「开启手机配对」后，生成用于二维码编码及可一键复制的 URI 载荷：

```text
dshbridge://v1?host=192.168.1.105&port=18443&code=482913&fp=<64位小写hex>&exp=1797044160
```

| 参数 | 类型 | 说明 |
|---|---|---|
| `host` | string | 电脑端绑定的 RFC 1918 私有 IPv4 地址 |
| `port` | integer | 监听端口（默认 `18443`，可配置范围 `1024–65535`） |
| `code` | string | 6 位数字一次性配对码（60 秒内有效、单次消费） |
| `fp` | string | 服务端 TLS 证书 DER 的 `SHA-256` 摘要（64 位小写十六进制） |
| `exp` | integer | 配对码过期的 Unix 秒级时间戳，用于客户端提前提示过期 |

### 1.4 通用请求头与响应头

| Header | 方向 | 必填 | 说明 |
|---|---|---|---|
| `Authorization` | 请求 | 除 `/health`、`/pair` 外必填 | 格式为 `Bearer <token>`，服务端对 `<token>` 计算 SHA-256 后与本地存储摘要做常量时间比对 |
| `X-Bridge-Protocol` | 请求/响应 | 响应必返，请求推荐 | 固定值 `1`，用于主版本兼容性校验 |
| `X-Request-Id` | 请求/响应 | 可选 | 客户端生成的短请求 ID（仅限 `[A-Za-z0-9_-]{1,64}`），服务端原样回显 |
| `X-File-SHA256` | 请求/响应 | `pull` 响应 / `push` 请求必填 | 传输文件原始字节流的 `SHA-256`（64 位小写十六进制） |

---

## 2. 统一错误响应结构与错误码表

所有非 `2xx` 响应统一返回 JSON 错误体：

```json
{
  "error": {
    "code": "SANDBOX_VIOLATION",
    "message": "Requested path is outside the allowed sandbox or contains a reparse point.",
    "retry_after_sec": null
  }
}
```

| HTTP 状态码 | `error.code` | 触发条件 | 审计日志事件 |
|---|---|---|---|
| `400` | `INVALID_REQUEST` | JSON 语法错误、缺少必填字段/Header 或参数类型越界 | `AUTH_REJECT` / 对应接口 `DENY` |
| `400` | `INVALID_PATH` | 路径为空、超长、含非法字符、冒号 `:` 或保留设备名 | `SANDBOX_VIOLATION` |
| `401` | `UNAUTHORIZED` | 缺失或无效的 `Authorization: Bearer` 令牌 | `AUTH_REJECT` |
| `401` | `TOKEN_EXPIRED` | 已绑定令牌超过有效期（默认 7 天） | `AUTH_REJECT` |
| `401` | `TOKEN_REVOKED` | 令牌已被电脑端手动吊销或被新设备配对顶替 | `AUTH_REJECT` |
| `403` | `SUBNET_FORBIDDEN` | 请求来源 IP 非私网地址或不在允许子网内 | `AUTH_REJECT` |
| `403` | `PAIRING_DISABLED` | 电脑端未开启配对窗口时调用 `/api/v1/pair` | `PAIR_FAIL` |
| `403` | `PAIRING_CODE_INVALID` | 配对码错误或已超过 60 秒有效期 | `PAIR_FAIL` |
| `403` | `EXTENSION_NOT_ALLOWED` | 文件扩展名不在当前白名单内 | `SANDBOX_VIOLATION` |
| `403` | `SANDBOX_VIOLATION` | 命中 `..` 穿越、规范化越界或 NTFS 重解析点（符号链接/联接） | `SANDBOX_VIOLATION` |
| `404` | `FILE_NOT_FOUND` | 目标文件不存在（或因不在白名单/为临时文件而被隐藏） | `FILE_PULL` (`DENY`) |
| `413` | `FILE_TOO_LARGE` | 文件字节数超过 `max_file_bytes`（默认 `52428800`，即 `50 MiB`） | `QUOTA_EXCEEDED` |
| `422` | `CHECKSUM_MISMATCH` | `push` 接收完成后实算 SHA-256 与请求头 `X-File-SHA256` 不一致 | `CHECKSUM_MISMATCH` |
| `423` | `FILE_LOCKED` | 目标文件正被电脑其他程序（如 Excel/WPS）独占锁定无法读取 | `FILE_PULL` (`DENY`) |
| `429` | `PAIRING_LOCKED` | 配对失败累计 5 次触发 300 秒冷却锁定（附带 `retry_after_sec`） | `PAIR_LOCKOUT` |
| `429` | `CONCURRENCY_LIMIT` | 同时进行的文件传输请求数超出服务端并发上限（默认 `2`） | 对应接口 `DENY` |
| `503` | `SERVICE_PAUSED` | 电脑端处于手动急停暂停或空闲超时挂起状态 | 对应接口 `DENY` |
| `507` | `INSUFFICIENT_STORAGE` | `<ROOT>` 所在磁盘剩余空间低于 `max_file_bytes * 4`（默认 `200 MiB`） | `QUOTA_EXCEEDED` |
| `500` | `INTERNAL_ERROR` | 未预期系统异常（响应中不回显堆栈与本机绝对路径） | 对应接口 `DENY` |

---

## 3. 核心接口契约（共 7 个最小必要接口）

### 3.1 连通性与状态自检：`GET /api/v1/health`

- **鉴权**：不需要 `Authorization`（仍受 TLS 指纹钉扎与私网源地址过滤约束）。
- **用途**：手机端状态条心跳检测、配对前验证网络连通性与版本匹配。
- **安全约束**：严禁返回宿主机用户名、计算机名、操作系统完整版本号或 `<ROOT>` 的盘符绝对路径。

**响应 `200 OK`**：
```json
{
  "protocol_version": 1,
  "bridge_version": "0.1.0",
  "status": "ready",
  "paired": true,
  "pairing_window_open": false,
  "root_label": "FinanceShare",
  "max_file_bytes": 52428800,
  "allowed_extensions": [".xlsx", ".docx", ".csv"],
  "server_time": "2026-12-12T10:55:01.204+08:00"
}
```

- `status` 枚举：`"ready"`（正常可读写） | `"paused"`（桌面手动暂停或空闲超时挂起）。

---

### 3.2 一次性动态码配对：`POST /api/v1/pair`

- **鉴权**：不需要 `Authorization`；仅在桌面端手动开启 60 秒配对窗口期间可用。
- **防爆破约束**：有效期内累计失败 5 次立即销毁配对码并锁定 300 秒，返回 `429 PAIRING_LOCKED`。

**请求体**：
```json
{
  "code": "482913",
  "device_id": "dshgo-android-7a3c9e12",
  "device_name": "Pixel 9 (DSH Go)"
}
```

- `code`：必填，6 位数字字符串。
- `device_id`：必填，正则 `^[A-Za-z0-9._-]{8,64}$`。
- `device_name`：必填，长度 `1–64` 字符，用于电脑桌面展示当前已绑定设备。

**响应 `200 OK`**：
```json
{
  "token": "<256-bit urlsafe random token>",
  "token_expires_at": "2026-12-19T10:55:01.204+08:00",
  "device_id": "dshgo-android-7a3c9e12",
  "root_label": "FinanceShare",
  "max_file_bytes": 52428800,
  "allowed_extensions": [".xlsx", ".docx", ".csv"]
}
```

- `token_expires_at` 默认返回 7 天后的到期时间。Windows 桌面启用「新配对长期有效（手动吊销）」后，新签发的令牌返回 `null`，可在桌面或手机端吊销。设置只影响之后签发的令牌。证书更换后，手机仍需重新配对以确认新指纹。
- **副作用**：若之前已有其他绑定设备，服务端立即吊销旧 Token 哈希并记录 `PAIR_SUCCESS` 审计事件；本次配对码立即销毁。

---

### 3.3 主动解绑当前令牌：`POST /api/v1/revoke`

- **鉴权**：需要有效 `Authorization: Bearer <token>`（即使服务处于 `paused` 状态也允许解绑）。
- **用途**：用户在手机端插件设置中主动断开并解绑电脑。

**请求体**：空对象 `{}` 或空请求体。

**响应 `200 OK`**：
```json
{
  "revoked": true,
  "ts": "2026-12-12T11:02:10.015+08:00"
}
```

---

### 3.4 列出与搜索受控目录文件：`GET /api/v1/files`

- **鉴权**：需要有效 Token；若服务处于 `paused` 状态返回 `503 SERVICE_PAUSED`。
- **用途**：列出或按关键字筛选 `inbox/` 与 `outbox/` 下的合规文件。

**查询参数**：

| 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `zone` | string | `inbox` | 枚举：`inbox`、`outbox`、`all` |
| `q` | string | 空 | 可选，对相对路径执行不区分大小写的子串匹配（最大 120 字符） |
| `ext` | string | 空 | 可选，按扩展名进一步筛选（如 `.xlsx`，必须属于当前白名单） |
| `limit` | integer | `200` | 返回条数上限，范围 `1–1000` |
| `offset` | integer | `0` | 分页偏移量，`>= 0` |

**过滤与安全规则**：
- 自动跳过隐藏的临时文件（`.tmp_*.part`）、Office 锁定临时文件（`~$*`）、非白名单扩展名文件以及任何带有 `FILE_ATTRIBUTE_REPARSE_POINT` 属性的目录或文件；
- 默认按 `mtime` 降序排列（最新修改的文件排在最前）。

**响应 `200 OK`**：
```json
{
  "zone": "inbox",
  "root_label": "FinanceShare",
  "total": 2,
  "limit": 200,
  "offset": 0,
  "items": [
    {
      "zone": "inbox",
      "rel_path": "2026-11/部门报销汇总.xlsx",
      "name": "部门报销汇总.xlsx",
      "ext": ".xlsx",
      "bytes": 184320,
      "mtime": "2026-12-11T17:40:22.000+08:00"
    },
    {
      "zone": "inbox",
      "rel_path": "供应商合同模板.docx",
      "name": "供应商合同模板.docx",
      "ext": ".docx",
      "bytes": 65536,
      "mtime": "2026-12-10T09:15:00.000+08:00"
    }
  ]
}
```

---

### 3.5 只读拉取源文件：`GET /api/v1/files/pull`

- **鉴权**：需要有效 Token；若服务处于 `paused` 状态返回 `503 SERVICE_PAUSED`。
- **单向隔离约束**：仅允许从 `inbox/` 只读拉取（不提供删除、修改接口，且不直接读取 `logs/` 或私有凭据区）。

**查询参数**：

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `path` | string | 是 | 相对 `inbox/` 的文件路径（UTF-8 Percent-Encoded） |

**服务端执行流程**：
1. 对解码后的 `path` 执行 7 层 NTFS 路径与重解析点校验；
2. 以只读二进制模式（`rb`）打开文件并检查实际字节数 `<= max_file_bytes`；
3. 预读流式计算 `SHA-256`（50 MiB 以内单文件耗时在毫秒级，确保响应头可同步携带精确摘要）；
4. 以 `64 KiB` 分块流式返回原始字节流，并在传输结束后写入 `FILE_PULL` 审计记录。

**响应 `200 OK`**：
- `Content-Type: application/octet-stream`
- `Content-Length: <实际字节数>`
- `X-File-Zone: inbox`
- `X-File-Path: <Percent-Encoded 规范化相对路径>`
- `X-File-SHA256: <64位小写hex>`
- `X-File-Mtime: <RFC 3339 时间戳>`
- Body：文件原始二进制字节流。

---

### 3.6 独占新建回传结果文件：`POST /api/v1/files/push`

- **鉴权**：需要有效 Token；若服务处于 `paused` 状态返回 `503 SERVICE_PAUSED`。
- **单向隔离约束**：仅允许写入 `outbox/`；绝不修改 `inbox/`，绝不覆盖 `outbox/` 中已存在的任何文件。

**请求头**：

| Header | 必填 | 说明 |
|---|---|---|
| `Content-Type` | 是 | 固定 `application/octet-stream` |
| `Content-Length` | 是 | 精确文件字节数，须满足 `1 <= Content-Length <= max_file_bytes`（禁止使用 `Transfer-Encoding: chunked`） |
| `X-Target-Name` | 是 | 期望保存至 `outbox/` 下的相对路径或文件名（UTF-8 Percent-Encoded，例如 `2026-11/报销汇总_已统计.xlsx`） |
| `X-File-SHA256` | 是 | 客户端预计算的文件 `SHA-256`（64 位小写十六进制） |
| `X-Source-Path` | 否 | 溯源字段，标识本次产出所依据的 `inbox/` 源文件相对路径（Percent-Encoded，仅记入审计日志） |

**请求体**：文件原始二进制字节流。

**服务端原子落盘与防重名规则**：
1. 对 `X-Target-Name` 执行 7 层路径守卫校验（允许在 `outbox/` 下创建最多 3 层合法相对子目录，且逐级校验不含重解析点）；
2. 校验 `Content-Length` 与目标磁盘剩余空间（须 `>= max_file_bytes * 4`）；
3. 在目标父目录或 `outbox/` 根下创建 `.tmp_<32位随机hex>.part` 临时文件，按 `64 KiB` 分块流式写入并同步累加计算 `SHA-256`；接收字节数超过 `Content-Length` 或 `max_file_bytes` 时立即中止并删除 `.part`；
4. 写入完成并 `fsync` 后，核对实算 `SHA-256` 与 `X-File-SHA256`：不一致立即删除 `.part` 并返回 `422 CHECKSUM_MISMATCH`；
5. 使用 Windows `MoveFileExW(src, dst, 0)`（**不传** `MOVEFILE_REPLACE_EXISTING`）执行无覆盖原子移动：若 `dst` 已存在，自动在主文件名末尾附加 `_YYYYMMDD_HHMMSS`（冲突时递增 `_01`..`_99`）重试，直至独占落盘成功；
6. 写入 `FILE_PUSH` 审计日志并返回 `201 Created`。

**响应 `201 Created`**：
```json
{
  "zone": "outbox",
  "requested_path": "2026-11/报销汇总_已统计.xlsx",
  "saved_path": "2026-11/报销汇总_已统计_20261212_105812.xlsx",
  "renamed": true,
  "bytes": 192512,
  "file_sha256": "a1b2c3d4e5f6...64位小写hex",
  "audit_seq": 43,
  "saved_at": "2026-12-12T10:58:12.410+08:00"
}
```

---

### 3.7 查阅近期审计回执：`GET /api/v1/audit/recent`

- **鉴权**：需要有效 Token。
- **用途**：供手机端插件面板展示近期文件拉取、回传及拒绝记录，方便核对。

**查询参数**：
- `limit`：可选整数，默认 `20`，范围 `1–100`。

**响应 `200 OK`**：
```json
{
  "items": [
    {
      "seq": 43,
      "ts": "2026-12-12T10:58:12.410+08:00",
      "event": "FILE_PUSH",
      "zone": "outbox",
      "rel_path": "2026-11/报销汇总_已统计_20261212_105812.xlsx",
      "bytes": 192512,
      "file_sha256": "a1b2c3d4...",
      "status": "ALLOW",
      "reason": "OK",
      "duration_ms": 45
    }
  ]
}
```

---

## 4. 手机端 `dsh-go` 插件工具映射与暂存生命周期约定

手机端插件（`plugin-dshgo`）将上述 HTTP 接口封装为 3 个面向 Agent 的标准工具，使对话中的任意文档需求都能无缝接入 `dsh-go` 内置的 `office-xlsx` / `office-docx` / `office-recalculate` 技能：

| Agent 工具名 | 对应桥梁接口 | 关键客户端行为与数据契约 |
|---|---|---|
| `pc_bridge_list` | `GET /api/v1/files` | 列出或搜索电脑 `inbox/` / `outbox/` 文件；返回结构化列表并通过 `presentationMeta` 渲染原生文件列表卡片 |
| `pc_bridge_pull` | `GET /api/v1/files/pull` | 下载指定 `inbox/` 文件至 `/root/workspace/.bridge_staging/<task_id>/<basename>`，校验 `X-File-SHA256` 一致后返回手机本地路径供 Agent 调用内置 Office 技能读写 |
| `pc_bridge_push` | `POST /api/v1/files/push` | 读取手机本地生成的新文件，计算 `SHA-256` 并回传至电脑 `outbox/`；收到 `201 Created` 且核对响应 `file_sha256` 一致后，**默认自动删除本次关联的 `.bridge_staging/<task_id>/` 暂存目录**，并渲染原生回传回执卡片 |

### 手机端暂存目录自动清理规则
1. **回传后即时清理**：`pc_bridge_push` 成功回传后，若未显式传入 `keep_staging: true`，插件立即删除对应 `<task_id>` 暂存子目录及其中的源文件副本与中间结果。
2. **超时兜底清理**：每次插件启动及每次调用 `pc_bridge_pull` 前，扫描 `/root/workspace/.bridge_staging/`，自动清理最后修改时间超过 `24 小时` 的残留任务目录。

---

## 5. 协议边界与已知失效条件

1. **不支持无长度分块上传（Chunked）与断点续传**：`POST /api/v1/files/push` 强制要求携带精确 `Content-Length` 且单次整文件传输；在极不稳定 Wi-Fi 下若传输中断，电脑端会自动清除残缺 `.part` 文件，客户端需重新发起完整 `push`。
2. **单向输入/输出目录隔离带来的二次修改限制**：`GET /api/v1/files/pull` 仅允许从 `inbox/` 读取。如果用户希望基于刚回传到 `outbox/` 的结果文件进行第二轮修改，需在电脑端确认无误后将其复制到 `inbox/`，或在手机端当前会话未清理前继续修改并再次 `push`。
3. **并发传输上限**：为防止多并发大文件 IO 影响办公电脑日常使用及避免并发落盘竞争，服务端默认限制同时进行的文件流式传输（`pull` + `push` 合计）不超过 `2` 个，超出的请求将收到 `429 CONCURRENCY_LIMIT`。
4. **文件独占锁冲突**：在 Windows 上，如果目标 `.xlsx` 或 `.docx` 正在被微软 Excel / WPS 以独占写锁打开且未关闭，`/api/v1/files/pull` 可能返回 `423 FILE_LOCKED`，需在电脑端保存并关闭该文档后重试。
5. **时钟偏差容忍**：配对码有效期由电脑端本地单调时钟（`time.monotonic()`）独立裁决，不依赖手机与电脑系统时间绝对同步；仅 `dshbridge://` URI 中的 `exp` 展示倒计时可能受双端系统时钟偏差影响。
