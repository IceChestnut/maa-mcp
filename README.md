# maa-mcp

MaaCore MCP Streamable HTTP daemon 的适配层，契约见 [P-08 规格](docs/specs/maa-mcp.md)。

`maa-mcp` 内建 [`src/tool`](src/tool/) 作为设备状态、独占租约、job、事件与 `MaaCoreBackend` 的核心引擎层（原独立 `maa-tool` crate 已并入）：

- Streamable HTTP 端点 `POST /mcp`：`initialize`、`tools/list`、`tools/call`、会话与协议版本头
- MCP 工具：`maa_get_capabilities`、`maa_list_devices`、`maa_get_device_status`、`maa_connect`、`maa_start_game`、`maa_submit_job`、`maa_get_job`、`maa_wait_job`、`maa_get_job_events`、`maa_cancel_job`、`maa_screenshot`
- 实时状态推送：`GET /events` / `GET /admin/events` SSE（支持 `Last-Event-ID` 补发与 `resync`）
- PlayCover 启动与置前：`PlayCoverLauncher`（`open -a` / `open -b`）+ 轮询 PlayTools TCP + 启动/连接按需自动连接（`--playcover DEVICE=BUNDLE_ID@ADDRESS`）
- Android 虚拟副屏托管：`AndroidVdispManager`（无窗口 `scrcpy --new-display=1280x720/240` + `ffmpeg` 原子帧缓存 + 内建 `maa-mcp adb-proxy` 透明路由 `screencap -p` / `input -d` / `am start --display`，支持 USB 与无线 ADB：`--android-vdisp DEVICE=PACKAGE@ADDRESS`）
- Bearer token 鉴权与只读 scope、`Origin` 同源校验、`--allow-cidr` 来源 IP 限制、JSONL 审计日志
- 默认开启可热配碎石锁（`enforce_no_stone`），覆盖 `Fight` 与 `Copilot` 系列任务
- 管理与诊断控制台（见 [P-08a 规格](docs/specs/maa-mcp-admin.md)）：`GET /healthz`（免鉴权）、`/admin/`（设备动态增删/启停/断连、可点击实时截图、下载代理热配置、检查更新/更新/重启应用、日志与脱敏配置）
- 资源安装子命令：`maa-mcp install|update|verify|status`
- 默认只监听 `127.0.0.1`

默认使用 `FakeBackend` 做本地联调（`--device emu-1`）；传入 `--maa-core-library` 与 `--maa-core-resource` 时在后台异步加载真实 `MaaCoreBackend`（`--maa-core-user-dir` 可同时开启 `/admin/logs/maacore` tail）。
