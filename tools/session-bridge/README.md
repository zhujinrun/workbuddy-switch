# workbuddy-switch-copylink

WorkBuddy Switch（账号切换工具）的**「先复制会话、再建立关联」安全伴侣脚本**。

专为「只想把 A 账号的会话搬到 B 账号并建立关联，然后**自己手动打开 WorkBuddy 切换/扫码登录**」的用户设计：**全程不写登录认证文件、不刷新 Token、不自动启动 WorkBuddy**。

## 解决什么问题

WorkBuddy 国内版 5.13+ 与第三方账号切换工具共用账号登录态时，常遇到「切换后掉登录 / 弹出重新扫码」：

1. 官方 `refresh_token` 是**一次性轮换**的：一处刷新换了新 Token，另一处手里的旧 Token 立即作废；若再拿作废的旧 Token 去刷新，官方会返回 `12153 invalid_grant: refresh token revoked`，**吊销整条登录会话**。
2. Switch 在关闭「仅会话关联模式」时，会在后台做 Token 保活、惰性刷新、积分查询、签到与旅行，与正在运行的 WorkBuddy 客户端**争抢同一条令牌链**。
3. Switch 原版的「账号管理 → 切换」按钮（`switch_account`）在流程末尾固定执行**写入账号库认证快照并自动重启 WorkBuddy**；若不传 `restart` 重启（或传 `restart=false`），则会拒绝会话复制/同步。用户无法直接通过它实现「只复制关联会话，不自动登录」。

## 工作原理与安全边界

本项目**不修改你原有的 `wb-switch-rust.exe`**，而是生成一个独立的副本 `wb-switch-bridge.exe`，在其内嵌前端脚本尾部追加一个**本地任务桥接 Hook**：

- Hook **只有在本机 `127.0.0.1:47888` 有本地服务返回特定 magic token 时才会执行**，平时绝不触发。
- 桥接任务**直接调用 Switch 自带的原生 Tauri 命令**：
  1. `copy_sessions_cross`：**先复制**会话（新 session ID 写入目标账号、源账号只读不变、自动建立跨账号关联组；目标已有有效副本的返回 `alreadyLinked` 自动跳过，不重复创建）。
  2. `session_links_preview_cross` + `session_sync_cross`：**再关联同步**——对已有的可快进（`fastForward`）关联组做增量同步。
- 同时强制写入 `session_only.json` 为 `{"enabled": true}`（Switch 原版的「仅会话关联模式」）。开启后 Switch 底层 Rust 函数层面拦截所有 Token 刷新、保活、积分查询与自动任务。
- 任务完成后**直接关闭桥接进程退出**，绝不启动 WorkBuddy；完成后由 Python 窗口弹窗通知用户，由用户自行手动登录。

## 前置环境

- Windows 10 / 11
- 已安装 [WorkBuddy Switch (`zhujinrun/workbuddy-switch`)](https://github.com/zhujinrun/workbuddy-switch) **v0.1.67**（本脚本已针对 v0.1.67 的资源表偏移与槽位大小验证；其他版本可传 `--table-off` / `--slot-cap` 参数调整）
- Node.js 22+（使用原生 `fetch` / ES Module）或脚本内自动识别本机 Node
- Python 3.10+（自带 `tkinter`，系统 Python 即可；如需桌面快捷方式需 `pywin32`）

## 快速使用

### 1. 生成桥接 EXE 副本

```bash
node build_bridge.cjs
# 默认从 %LOCALAPPDATA%\workbuddy-switch\wb-switch-rust.exe 读取，
# 在同目录生成 wb-switch-bridge.exe（原文件不动）
```

### 2. 使用图形确认窗口（推荐）

双击运行 `gui_copy_link.pyw`（或用 `pythonw.exe` 打开）：

1. 窗口自动识别当前登录的来源账号，勾选 1 个或多个目标账号。
2. 点一次「确认并后台自动执行」，窗口隐藏到后台自动：
   - 检查并关闭 WorkBuddy（先正常发 WM_CLOSE 退出，防止数据库 `-shm` 锁定），并在 `~/.wb-switch/backups/` 本地备份认证文件（仅备份，不写回）。
   - 在后台调用 Switch 原生引擎执行「先复制、再关联」。
   - 完成后响铃并弹出结果汇总窗口（同时在桌面生成 `上次复制关联结果.txt`）。

可选：运行 `python make_shortcut.py` 在桌面生成一键快捷方式（无黑框）。

### 3. 命令行模式

```bash
node cli.mjs                      # 交互式选择来源/目标
node cli.mjs --source 来源昵称 --target 目标昵称 --yes
```

## 文件说明

| 文件 | 作用 |
| --- | --- |
| `build_bridge.cjs` | 从本地已安装的 Switch 读取前端包并生成独立桥接 EXE 副本 |
| `bridge-engine.mjs` | 本地回环 HTTP 桥接服务（带 CORS 与 magic 校验），拉起与回收桥接进程 |
| `run_job.mjs` | 无界面任务入口，支持多目标批处理与 `dryRun` 自检 |
| `gui_copy_link.pyw` | tkinter 确认窗口与后台执行器、完成弹窗 |
| `cli.mjs` | 纯命令行交互入口 |
| `make_shortcut.py` | 在 Windows 桌面创建无黑框快捷方式 |

## 注意事项

- 使用前请先在 Switch「设置」确认「仅会话关联模式」开启（本工具每次运行也会自动写入开启）。**手动关闭该模式会恢复 Switch 的后台 Token 刷新。**
- 若在 Switch 里手动点「账号管理 → 切换 → 确认切换」，仍会按原版逻辑写入登录态并重启 WorkBuddy，与本工具无关。
- 仓库不包含任何 `.exe` 二进制、账号库文件或 Token。所有会话正文读写均由 Switch 自己的原生引擎完成。

## 开源协议与致谢

本项目代码采用 **MIT License** 开源。

本工具作为配套脚本运行，核心会话复制、关联、同步与「仅会话关联模式」能力由上游项目 [WorkBuddy Switch](https://github.com/zhujinrun/workbuddy-switch)（MIT License）提供。上游项目的 MIT 版权声明全文见 上游 MIT 声明见根目录 LICENSE。
