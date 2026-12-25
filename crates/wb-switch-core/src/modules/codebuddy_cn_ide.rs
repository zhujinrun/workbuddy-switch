//! CodeBuddy CN IDE（官方 5.1.x 更名后为 WorkBuddy Code CN，桌面客户端）账号切换。
//!
//! 复用 WorkBuddy 账号库中的 CN token（www.codebuddy.cn），写入
//! `~/Library/Application Support/CodeBuddy CN/.../state.vscdb` 的 Safe Storage
//! secret，并可选重启 IDE。新旧名称共用同一用户数据目录（`CodeBuddy CN`），
//! 与 CodeBuddy CLI（`~/.codebuddy`）完全独立。

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::modules::account::{self, get_str};
use crate::modules::auth_file::{self, PlainAuthTokens};
#[cfg(not(target_os = "windows"))]
use crate::modules::config::home_dir;
use crate::modules::config::{
    atomic_write, clear_codebuddy_cn_app_cache, load_codebuddy_cn_app_cache, now_ms,
    save_codebuddy_cn_app_cache, store_dir,
};
// 复用 process 模块带并发管道读取的正确实现；本地轮询版会在子进程输出
// 超过 64KB（如 `ps -axo pid=,args=`）时因管道写满而死锁到超时。
use crate::modules::process;
use crate::modules::process::run_cmd_timeout as run_cmd;
use crate::modules::variant::codebuddy_domain_for;
use crate::modules::vscode_cn_inject::{
    codebuddy_cn_data_dir, codebuddy_cn_state_db_path, has_secret_row_for,
    inject_codebuddy_cn_secret, read_codebuddy_cn_secret, CODEBUDDY_CN_TARGET,
};

const STATE_FILE: &str = "codebuddy_cn_ide.json";
#[cfg(target_os = "macos")]
const MACOS_BUNDLE_ID: &str = "com.tencent.codebuddycn";
/// 2026 官方更名后的应用名在前，旧版应用名继续兼容（升级安装可能仍沿用旧名）。
#[cfg(target_os = "macos")]
const MACOS_APP_NAMES: [&str; 2] = ["WorkBuddy Code CN.app", "CodeBuddy CN.app"];

fn state_path() -> PathBuf {
    store_dir().join(STATE_FILE)
}

fn load_state() -> Value {
    std::fs::read_to_string(state_path())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({}))
}

fn save_state(state: &Value) -> Result<(), String> {
    let path = state_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let content = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    atomic_write(&path, &content).map_err(|e| e.to_string())
}

fn set_active_account_id(account_id: &str) -> Result<(), String> {
    let mut state = load_state();
    if let Some(obj) = state.as_object_mut() {
        obj.insert("activeAccountId".to_string(), json!(account_id));
        obj.insert("updatedAt".to_string(), json!(now_ms()));
    }
    save_state(&state)
}

fn active_account_id_from_state() -> Option<String> {
    load_state()
        .get("activeAccountId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// 构造注入到 CN IDE 的会话 JSON（与 CN 客户端登录态写入结构一致）。
pub fn build_session_json(acc: &Value) -> String {
    let uid = get_str(acc, "uid").unwrap_or_default();
    let nickname = get_str(acc, "nickname").unwrap_or_default();
    let enterprise_id = get_str(acc, "enterpriseId")
        .or_else(|| get_str(acc, "enterprise_id"))
        .unwrap_or_default();
    let enterprise_name = get_str(acc, "enterpriseName")
        .or_else(|| get_str(acc, "enterprise_name"))
        .unwrap_or_default();
    let domain = codebuddy_domain_for(
        get_str(acc, "domain").unwrap_or_default().as_str(),
        account::variant_of(acc),
    );
    let refresh_token = get_str(acc, "refresh_token").unwrap_or_default();
    let access_token = get_str(acc, "access_token").unwrap_or_default();
    let token_type = get_str(acc, "token_type").unwrap_or_else(|| "Bearer".to_string());
    let now = now_ms();
    let expires_at = acc.get("expiresAt").and_then(|v| v.as_i64()).unwrap_or(0);
    let refresh_expires_at = acc
        .get("refreshExpiresAt")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let refreshed_at = acc
        .get("refreshedAt")
        .and_then(|v| v.as_i64())
        .unwrap_or(now);
    // 官方 IDE 会话 JSON 的 expiresIn / refreshExpiresIn 是相对秒数，不是绝对时间戳；
    // refreshExpiresAt 与 lastRefreshTime 也要用账号库真实时效，填 0 或 now 会让注入会话立即失效。
    let expires_in = ((expires_at - now) / 1000).max(0);
    let refresh_expires_in = ((refresh_expires_at - now) / 1000).max(0);
    let auth_raw = acc.get("auth_raw").filter(|v| v.is_object());
    let session_state = auth_raw
        .and_then(|a| get_str(a, "sessionState"))
        .unwrap_or_default();
    let scope = auth_raw
        .and_then(|a| get_str(a, "scope"))
        .unwrap_or_default();

    json!({
        "id": "Tencent-Cloud.genie-ide-cn",
        "token": access_token,
        "refreshToken": refresh_token,
        "expiresAt": expires_at,
        "domain": domain,
        "accessToken": format!("{uid}+{access_token}"),
        "converted": true,
        "account": {
            "id": uid,
            "uid": uid,
            "label": nickname,
            "nickname": nickname,
            "enterpriseId": enterprise_id,
            "enterpriseName": enterprise_name,
            "pluginEnabled": true,
            "lastLogin": true,
        },
        "auth": {
            "accessToken": access_token,
            "refreshToken": refresh_token,
            "tokenType": token_type,
            "domain": domain,
            "expiresAt": expires_at,
            "expiresIn": expires_in,
            "refreshExpiresIn": refresh_expires_in,
            "refreshExpiresAt": refresh_expires_at,
            "lastRefreshTime": refreshed_at,
            "sessionState": session_state,
            "scope": scope,
        }
    })
    .to_string()
}

/// 从 secret 明文（JSON 或 `uid+token`）解析出 (uid, access_token)。
///
/// 同时供 CodeBuddy CN IDE 与 VS Code CodeBuddy 扩展（`vscode_ext`）复用。
pub(crate) fn parse_token_from_secret(secret: &str) -> Option<(Option<String>, String)> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        let token = value
            .get("token")
            .or_else(|| value.get("access_token"))
            .or_else(|| value.get("accessToken"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                value
                    .get("auth")
                    .and_then(|a| a.get("accessToken").or_else(|| a.get("access_token")))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })?;
        let uid = value
            .get("uid")
            .or_else(|| value.pointer("/account/uid"))
            .or_else(|| value.pointer("/account/id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        // accessToken 可能是 `uid+token`
        if let Some((prefix, suffix)) = token.split_once('+') {
            let suffix = suffix.trim();
            if !suffix.is_empty() {
                let uid = uid.or_else(|| {
                    let p = prefix.trim();
                    if p.is_empty() {
                        None
                    } else {
                        Some(p.to_string())
                    }
                });
                return Some((uid, suffix.to_string()));
            }
        }
        return Some((uid, token));
    }
    if let Some((prefix, suffix)) = trimmed.split_once('+') {
        let suffix = suffix.trim();
        if !suffix.is_empty() {
            let uid = {
                let p = prefix.trim();
                if p.is_empty() {
                    None
                } else {
                    Some(p.to_string())
                }
            };
            return Some((uid, suffix.to_string()));
        }
    }
    Some((None, trimmed.to_string()))
}

/// 在账号库中按 uid / access_token 匹配账号；供 CN IDE 与 VS Code 扩展复用。
pub(crate) fn match_account_for_token(uid: Option<&str>, token: &str) -> Option<Value> {
    let accounts = account::load_accounts();
    if let Some(uid) = uid.filter(|s| !s.is_empty()) {
        if let Some(acc) = accounts
            .iter()
            .find(|a| get_str(a, "uid").as_deref() == Some(uid))
        {
            return Some(acc.clone());
        }
    }
    accounts
        .into_iter()
        .find(|a| get_str(a, "access_token").as_deref() == Some(token))
}

/// 本机 IDE 当前登录态（来自共享明文 `.info` 或 `state.vscdb` secret）的解析结果。
#[derive(Debug, Clone)]
struct IdeLoginCreds {
    uid: String,
    tokens: PlainAuthTokens,
    source: &'static str,
    last_refresh_ms: i64,
}

// 新版共享登录文件：`CodeBuddyExtension/Data/Public/auth/Tencent-Cloud.genie-ide-cn*.info`。
// 只读、不联网；它是 IDE 登录/刷新后写入的明文凭据，可用于更新账号库。
const SHARED_CN_IDE_AUTH_PREFIX: &str = "Tencent-Cloud.genie-ide-cn";

fn shared_cn_ide_auth_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let base = dirs::data_local_dir()?;
    #[cfg(not(target_os = "windows"))]
    let base = dirs::data_dir()?;
    Some(
        base.join("CodeBuddyExtension")
            .join("Data")
            .join("Public")
            .join("auth"),
    )
}

/// 在共享登录目录中挑选最新的 CN IDE 明文 `.info`（前缀匹配，兼容文件名细微变化）。
fn newest_shared_cn_ide_info_in(dir: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with(SHARED_CN_IDE_AUTH_PREFIX) || !name.ends_with(".info") {
            continue;
        }
        let modified = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .unwrap_or(std::time::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(current, _)| modified > *current) {
            best = Some((modified, path));
        }
    }
    best.map(|(_, path)| path)
}

fn clean_plain_tokens(mut tokens: PlainAuthTokens) -> PlainAuthTokens {
    if tokens.expires_at.is_some_and(|v| v <= 0) {
        tokens.expires_at = None;
    }
    if tokens.refresh_expires_at.is_some_and(|v| v <= 0) {
        tokens.refresh_expires_at = None;
    }
    if tokens.last_refresh_time.is_some_and(|v| v <= 0) {
        tokens.last_refresh_time = None;
    }
    tokens
}

fn parse_ide_shared_info(
    root: &Value,
    mtime_ms: i64,
    source: &'static str,
) -> Option<IdeLoginCreds> {
    let uid = auth_file::snapshot_account_uid(root)?;
    let mut tokens = clean_plain_tokens(auth_file::plain_tokens_from_auth_snapshot(root)?);
    if tokens.last_refresh_time.is_none() {
        tokens.last_refresh_time = Some(mtime_ms);
    }
    let last_refresh_ms = tokens.last_refresh_time.unwrap_or(mtime_ms);
    Some(IdeLoginCreds {
        uid,
        tokens,
        source,
        last_refresh_ms,
    })
}

fn read_shared_ide_login_creds() -> Option<IdeLoginCreds> {
    let dir = shared_cn_ide_auth_dir()?;
    let path = newest_shared_cn_ide_info_in(&dir)?;
    let text = std::fs::read_to_string(&path).ok()?;
    let root: Value = serde_json::from_str(&text).ok()?;
    let mtime_ms = std::fs::metadata(&path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_else(now_ms);
    parse_ide_shared_info(&root, mtime_ms, "shared-info")
}

/// 兼容旧版/共享文件缺失：从已解密的本机 IDE secret JSON 构造同样的凭据元数据。
fn tokens_from_secret_root(root: &Value, access: String) -> PlainAuthTokens {
    let auth = root.get("auth");
    let pick = |key: &str| -> Option<Value> {
        root.get(key)
            .or_else(|| auth.and_then(|a| a.get(key)))
            .cloned()
    };
    let text = |key: &str| -> Option<String> {
        pick(key)
            .and_then(|v| v.as_str().map(str::to_string))
            .filter(|s| !s.trim().is_empty())
    };
    let ts = |key: &str| -> Option<i64> { pick(key).and_then(|v| v.as_i64()).filter(|v| *v > 0) };
    PlainAuthTokens {
        access_token: access,
        refresh_token: text("refreshToken").or_else(|| text("refresh_token")),
        token_type: text("tokenType").or_else(|| text("token_type")),
        domain: text("domain"),
        expires_at: ts("expiresAt"),
        refresh_expires_at: ts("refreshExpiresAt"),
        last_refresh_time: ts("lastRefreshTime"),
    }
}

fn read_secret_ide_login_creds() -> Option<IdeLoginCreds> {
    let secret = read_codebuddy_cn_secret(None).ok().flatten()?;
    let (uid, access) = parse_token_from_secret(&secret)?;
    let uid = uid?;
    let root: Value = serde_json::from_str(&secret).ok()?;
    let tokens = tokens_from_secret_root(&root, access);
    // 真实 IDE secret 带 `auth.lastRefreshTime`；缺失时不伪造"现在"，避免把旧令牌伪装成新鲜。
    let last_refresh_ms = tokens.last_refresh_time.unwrap_or(0);
    Some(IdeLoginCreds {
        uid,
        tokens,
        source: "state-secret",
        last_refresh_ms,
    })
}

/// 同时读取共享明文 `.info` 与 `state.vscdb` secret，取刷新时间更新的一份。
///
/// 正常两者一致；若 IDE 刚完成刷新只更新了其中一处，优先使用更新的凭据，
/// 避免把旧凭据同步回账号库或写入 IDE。时间相同时以 IDE 实际读取的 secret 为准。
fn read_current_ide_login_creds() -> Option<IdeLoginCreds> {
    let shared = read_shared_ide_login_creds();
    let secret = read_secret_ide_login_creds();
    match (shared, secret) {
        (Some(shared), Some(secret)) => {
            if secret.last_refresh_ms >= shared.last_refresh_ms {
                Some(secret)
            } else {
                Some(shared)
            }
        }
        (Some(shared), None) => Some(shared),
        (None, secret) => secret,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CredentialSyncOutcome {
    Updated,
    AlreadyCurrent,
    KeptNewerStore,
}

/// 把 IDE 当前明文凭据写入同 uid 账号；仅当传入凭据不早于账号库 `refreshedAt` 时覆盖，
/// 防止较旧的共享文件（或旧 secret）反向覆盖账号库中更新的凭据。
fn apply_ide_creds_to_accounts(
    accounts: &mut [Value],
    creds: &IdeLoginCreds,
) -> Option<(usize, CredentialSyncOutcome)> {
    let index = accounts
        .iter()
        .position(|account| get_str(account, "uid").as_deref() == Some(creds.uid.as_str()))?;
    let existing = &accounts[index];
    let existing_time = existing
        .get("refreshedAt")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let access_matches =
        get_str(existing, "access_token").as_deref() == Some(creds.tokens.access_token.as_str());
    let refresh_matches =
        creds.tokens.refresh_token.as_ref().is_none_or(|token| {
            get_str(existing, "refresh_token").as_deref() == Some(token.as_str())
        });
    if access_matches && refresh_matches {
        if existing_time == creds.last_refresh_ms {
            return Some((index, CredentialSyncOutcome::AlreadyCurrent));
        }
        if existing_time > creds.last_refresh_ms {
            return Some((index, CredentialSyncOutcome::KeptNewerStore));
        }
        let mut updated = existing.clone();
        updated["refreshedAt"] = json!(creds.last_refresh_ms);
        if let Some(obj) = updated.as_object_mut() {
            obj.remove("needs_relogin");
            obj.remove("needs_relogin_reason");
        }
        accounts[index] = updated;
        return Some((index, CredentialSyncOutcome::Updated));
    }
    if existing_time > creds.last_refresh_ms {
        return Some((index, CredentialSyncOutcome::KeptNewerStore));
    }
    let mut updated = existing.clone();
    auth_file::apply_plain_auth_tokens(&mut updated, &creds.tokens);
    if updated.get("refreshedAt").and_then(Value::as_i64) != Some(creds.last_refresh_ms) {
        updated["refreshedAt"] = json!(creds.last_refresh_ms);
    }
    accounts[index] = updated;
    Some((index, CredentialSyncOutcome::Updated))
}

fn sync_current_credentials_inner() -> (Value, Option<IdeLoginCreds>) {
    let Some(creds) = read_current_ide_login_creds() else {
        return (
            json!({
                "ok": true,
                "synced": false,
                "matched": false,
                "status": "no_local_login",
                "message": "未读取到本机 IDE 明文登录态（可能尚未登录或共享登录文件未生成），未同步凭据。",
            }),
            None,
        );
    };
    let mut accounts = account::load_accounts();
    let Some((index, outcome)) = apply_ide_creds_to_accounts(&mut accounts, &creds) else {
        return (
            json!({
                "ok": true,
                "synced": false,
                "matched": false,
                "status": "not_in_store",
                "message": "本机 IDE 已登录，但账号库中没有对应账号；未同步（不会新建账号）。",
            }),
            Some(creds),
        );
    };
    let account = accounts[index].clone();
    if outcome == CredentialSyncOutcome::Updated {
        if let Err(error) = account::save_accounts(&accounts) {
            return (
                json!({
                    "ok": false,
                    "synced": false,
                    "matched": true,
                    "status": "write_failed",
                    "accountId": get_str(&account, "id"),
                    "message": format!("同步 IDE 明文凭据写盘失败: {error}"),
                }),
                Some(creds),
            );
        }
    }
    let (status, message) = match outcome {
        CredentialSyncOutcome::Updated => (
            "updated",
            "已从本机 IDE 明文登录态同步凭据（仅本地读取，不联网、不刷新）",
        ),
        CredentialSyncOutcome::AlreadyCurrent => {
            ("already_current", "账号库凭据与 IDE 当前明文登录态一致")
        }
        CredentialSyncOutcome::KeptNewerStore => (
            "kept_newer_store",
            "账号库凭据比 IDE 共享登录文件更新，已保留账号库凭据",
        ),
    };
    (
        json!({
            "ok": true,
            "synced": outcome == CredentialSyncOutcome::Updated,
            "matched": true,
            "status": status,
            "accountId": get_str(&account, "id"),
            "account": account::account_meta(&account),
            "refreshedAt": account.get("refreshedAt").cloned().unwrap_or(Value::Null),
            "source": creds.source,
            "message": message,
        }),
        Some(creds),
    )
}

/// 只读本机 IDE 明文共享登录文件并同步账号库对应账号的明文凭据。
///
/// 不访问网络、不调用刷新接口、不新建账号；仅当传入凭据不早于账号库 `refreshedAt` 时覆盖。
pub fn sync_current_credentials() -> Value {
    sync_current_credentials_inner().0
}

fn fmt_ms(ms: i64) -> String {
    if ms <= 0 {
        return "未知".to_string();
    }
    use chrono::TimeZone;
    chrono::Local
        .timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.format("%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| format!("时间戳 {ms}"))
}

/// 切换前凭据新鲜度校验：只在「有本地证据表明账号库凭据落后于在线登录态」时阻止，
/// 不做网络校验、不猜测其他设备；返回原因供上层在关闭 IDE 前拒绝。
fn switch_guard_reason(
    acc: &Value,
    ide_creds: Option<&IdeLoginCreds>,
    wb_live: Option<&Value>,
) -> Option<String> {
    let uid = get_str(acc, "uid")?;
    if let Some(exp) = acc
        .get("expiresAt")
        .and_then(Value::as_i64)
        .filter(|v| *v > 0)
    {
        if exp <= now_ms() {
            return Some(format!(
                "账号库 access_token 已过期（有效期至 {}），请先在该账号客户端重新登录并同步后再切换",
                fmt_ms(exp)
            ));
        }
    }
    let store_time = acc.get("refreshedAt").and_then(Value::as_i64).unwrap_or(0);
    if let Some(creds) = ide_creds.filter(|c| c.uid == uid) {
        let same_access =
            get_str(acc, "access_token").as_deref() == Some(creds.tokens.access_token.as_str());
        if !same_access && (creds.last_refresh_ms <= 0 || store_time < creds.last_refresh_ms) {
            return Some(format!(
                "目标账号是当前 IDE 登录账号，但账号库凭据（{}）早于 IDE 当前登录态（{}）且同步未生效，请刷新账号页或检查账号库写入权限后重试",
                fmt_ms(store_time),
                fmt_ms(creds.last_refresh_ms)
            ));
        }
    }
    if let Some(live) = wb_live {
        if auth_file::snapshot_account_uid(live).as_deref() == Some(uid.as_str()) {
            if let Some(live_time) = auth_file::snapshot_last_refresh_time(live) {
                if store_time < live_time {
                    return Some(format!(
                        "该账号当前在 WorkBuddy 在线（最近刷新 {}），账号库凭据较旧（{}）；直接写入旧令牌可能导致 WorkBuddy 掉线。请先在 WorkBuddy 中退出该账号，或在 IDE 中手动登录该账号完成同步后再切换",
                        fmt_ms(live_time),
                        fmt_ms(store_time)
                    ));
                }
            }
        }
    }
    None
}

fn windows_image_stem(name: &str) -> &str {
    let file = name.rsplit(['\\', '/']).next().unwrap_or(name).trim();
    if file.len() >= 4 && file[file.len() - 4..].eq_ignore_ascii_case(".exe") {
        file[..file.len() - 4].trim()
    } else {
        file
    }
}

/// 精确映像名：`WorkBuddy Code CN`（更名后）或 `CodeBuddy CN`（旧版），忽略 .exe / 路径 / 大小写。
#[cfg_attr(not(any(test, target_os = "windows")), allow(dead_code))]
fn is_codebuddy_cn_image_name(name: &str) -> bool {
    let stem = windows_image_stem(name);
    stem.eq_ignore_ascii_case("WorkBuddy Code CN") || stem.eq_ignore_ascii_case("CodeBuddy CN")
}

fn is_plain_codebuddy_image_name(name: &str) -> bool {
    windows_image_stem(name).eq_ignore_ascii_case("CodeBuddy")
}

/// 路径是否含独立目录分量 `WorkBuddy Code CN`（更名后）或 `CodeBuddy CN`（旧版，升级沿用），
/// 不是国际版安装目录 `CodeBuddy` / `WorkBuddy Code`。
fn path_contains_codebuddy_cn_dir(path: &str) -> bool {
    path.split(['\\', '/']).any(|part| {
        part.eq_ignore_ascii_case("WorkBuddy Code CN") || part.eq_ignore_ascii_case("CodeBuddy CN")
    })
}

/// Windows CN 可执行文件：`WorkBuddy Code CN.exe` / `CodeBuddy CN.exe`，
/// 或位于 CN 安装目录下的旧文件名 `CodeBuddy.exe`。
/// 国际版 `%LOCALAPPDATA%\Programs\CodeBuddy\CodeBuddy.exe` 不算。
#[cfg_attr(not(any(test, target_os = "windows")), allow(dead_code))]
fn is_codebuddy_cn_windows_exe(path: &str) -> bool {
    if is_codebuddy_cn_image_name(path) {
        return true;
    }
    is_plain_codebuddy_image_name(path) && path_contains_codebuddy_cn_dir(path)
}

fn persist_cn_app_cache(path: &Path) {
    if load_codebuddy_cn_app_cache().as_deref() == Some(path) {
        return;
    }
    let _ = save_codebuddy_cn_app_cache(path);
}

#[cfg(target_os = "macos")]
fn macos_cn_app_candidates(home: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for app in MACOS_APP_NAMES {
        out.push(PathBuf::from("/Applications").join(app));
        out.push(home.join("Applications").join(app));
    }
    out
}

#[cfg(target_os = "macos")]
fn macos_cn_main_patterns(resolved_app: Option<&Path>) -> Vec<String> {
    match resolved_app {
        Some(app) => vec![format!("{}/Contents/MacOS", app.display())],
        None => MACOS_APP_NAMES
            .iter()
            .map(|app| format!("{app}/Contents/MacOS"))
            .collect(),
    }
}

#[cfg(target_os = "macos")]
fn macos_cn_bundle_patterns(resolved_app: Option<&Path>) -> Vec<String> {
    match resolved_app {
        Some(app) => vec![app.display().to_string()],
        None => MACOS_APP_NAMES
            .iter()
            .map(|app| (*app).to_string())
            .collect(),
    }
}

#[cfg(target_os = "macos")]
fn macos_cn_running_app_path() -> Option<PathBuf> {
    let patterns = macos_cn_main_patterns(None);
    for (_pid, args) in process::macos_rows_by_patterns(&patterns) {
        if let Some(p) = process::extract_app_bundle_from_args(&args) {
            if process::is_app_bundle(&p) {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn macos_cn_mdfind_app_path() -> Option<PathBuf> {
    let query = format!("kMDItemCFBundleIdentifier == '{MACOS_BUNDLE_ID}'c");
    let out = run_cmd("mdfind", &[query.as_str()], 5)?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(PathBuf::from)
}

#[cfg(target_os = "macos")]
fn macos_cn_app_path_resolved() -> Option<PathBuf> {
    if let Some(p) = macos_cn_running_app_path() {
        persist_cn_app_cache(&p);
        return Some(p);
    }
    if let Some(cached) = load_codebuddy_cn_app_cache() {
        if process::is_app_bundle(&cached) {
            return Some(cached);
        }
        clear_codebuddy_cn_app_cache();
    }
    for p in macos_cn_app_candidates(&home_dir()) {
        if process::is_app_bundle(&p) {
            persist_cn_app_cache(&p);
            return Some(p);
        }
    }
    if let Some(p) = macos_cn_mdfind_app_path() {
        if process::is_app_bundle(&p) {
            persist_cn_app_cache(&p);
            return Some(p);
        }
    }
    None
}

#[cfg_attr(not(any(test, target_os = "windows")), allow(dead_code))]
fn windows_cn_fallback_exe_candidates(
    local_appdata: Option<&str>,
    program_files: Option<&str>,
    program_files_x86: Option<&str>,
    username: Option<&str>,
    drives: &[char],
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.iter().any(|e| e == &p) {
            out.push(p);
        }
    };
    // 更名后的全新安装 → 旧名升级安装 → 沿用旧版 CodeBuddy.exe 文件名的更早版本。
    let variants = [
        ("WorkBuddy Code CN", "WorkBuddy Code CN.exe"),
        ("CodeBuddy CN", "CodeBuddy CN.exe"),
        ("CodeBuddy CN", "CodeBuddy.exe"),
    ];
    let mut push_install = |base: PathBuf| {
        for (folder, exe) in variants {
            push(base.join(folder).join(exe));
        }
    };
    if let Some(local) = local_appdata.map(str::trim).filter(|s| !s.is_empty()) {
        push_install(PathBuf::from(local).join("Programs"));
    }
    if let Some(pf) = program_files.map(str::trim).filter(|s| !s.is_empty()) {
        push_install(PathBuf::from(pf));
    }
    if let Some(pf86) = program_files_x86.map(str::trim).filter(|s| !s.is_empty()) {
        push_install(PathBuf::from(pf86));
    }
    let user = username.map(str::trim).filter(|s| !s.is_empty());
    for drive in drives {
        let letter = drive.to_ascii_uppercase();
        if !letter.is_ascii_alphabetic() {
            continue;
        }
        let root = format!("{letter}:");
        if let Some(user) = user {
            push_install(
                PathBuf::from(&root)
                    .join("Users")
                    .join(user)
                    .join("AppData")
                    .join("Local")
                    .join("Programs"),
            );
        }
        push_install(PathBuf::from(&root).join("Program Files"));
    }
    out
}

#[cfg_attr(not(any(test, target_os = "windows")), allow(dead_code))]
fn keep_windows_cn_row(row: &process::WindowsProcessRow) -> bool {
    let path_s = row
        .exe_path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let file_name = path_s.rsplit(['\\', '/']).next().unwrap_or("").trim();
    if process::is_self_image_name(&row.name) || process::is_self_image_name(file_name) {
        return false;
    }
    if process::is_crashpad_helper_name(&row.name) || process::is_crashpad_helper_name(file_name) {
        return false;
    }
    is_codebuddy_cn_windows_exe(&row.name)
        || is_codebuddy_cn_windows_exe(file_name)
        || (!path_s.is_empty() && is_codebuddy_cn_windows_exe(&path_s))
}

#[cfg(target_os = "windows")]
fn is_existing_cn_exe(path: &Path) -> bool {
    path.is_file() && is_codebuddy_cn_windows_exe(&path.to_string_lossy())
}

#[cfg(target_os = "windows")]
fn windows_cn_cim_process_script() -> &'static str {
    "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | \
         Where-Object { $_.Name -eq 'WorkBuddy Code CN.exe' -or $_.Name -eq 'CodeBuddy CN.exe' -or $_.Name -eq 'CodeBuddy.exe' } | \
         ForEach-Object { '{0}|{1}|{2}' -f $_.ProcessId, $_.Name, $_.ExecutablePath }"
}

#[cfg(target_os = "windows")]
fn windows_cn_process_rows() -> Vec<process::WindowsProcessRow> {
    let self_pid = std::process::id();
    if let Some(stdout) = process::ps_output(windows_cn_cim_process_script(), 5) {
        let rows: Vec<_> = process::parse_windows_process_rows(&stdout)
            .into_iter()
            .filter(|row| row.pid != self_pid && keep_windows_cn_row(row))
            .collect();
        if !rows.is_empty() {
            return rows;
        }
    }
    let mut rows = Vec::new();
    rows.extend(process::windows_tasklist_image_rows(
        "WorkBuddy Code CN.exe",
    ));
    rows.extend(process::windows_tasklist_image_rows("CodeBuddy CN.exe"));
    rows.extend(process::windows_tasklist_image_rows("CodeBuddy.exe"));
    rows.into_iter()
        .filter(|row| row.pid != self_pid && keep_windows_cn_row(row))
        .collect()
}

#[cfg(target_os = "windows")]
fn windows_cn_running_exe() -> Option<PathBuf> {
    let stdout = process::ps_output(windows_cn_cim_process_script(), 5)?;
    for row in process::parse_windows_process_rows(&stdout) {
        if !keep_windows_cn_row(&row) {
            continue;
        }
        if let Some(p) = row.exe_path {
            if is_existing_cn_exe(&p) {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn windows_cn_registry_exe_candidates() -> Vec<PathBuf> {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$out = @()
$names = @('WorkBuddy Code CN.exe', 'CodeBuddy CN.exe', 'CodeBuddy.exe')
$appHives = @(
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths'
)
foreach ($hive in $appHives) {
  foreach ($n in $names) {
    $key = Join-Path $hive $n
    $props = Get-ItemProperty -LiteralPath $key
    if ($props) {
      $def = $props.'(default)'
      if ($def) { $out += [string]$def }
      if ($props.Path) { $out += [string](Join-Path $props.Path $n) }
    }
  }
}
$unHives = @(
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)
foreach ($hive in $unHives) {
  Get-ChildItem -LiteralPath $hive | ForEach-Object {
    $dn = $_.GetValue('DisplayName')
    if (-not $dn) { return }
    $dnl = [string]$dn
    if ($dnl -match 'workbuddy-switch|wb-switch') { return }
    if ($dnl -notmatch 'WorkBuddy Code CN|CodeBuddy CN') { return }
    $icon = $_.GetValue('DisplayIcon')
    if ($icon) { $out += [string]$icon }
    $loc = $_.GetValue('InstallLocation')
    if ($loc) {
      $out += [string](Join-Path $loc 'WorkBuddy Code CN.exe')
      $out += [string](Join-Path $loc 'CodeBuddy CN.exe')
      $out += [string](Join-Path $loc 'CodeBuddy.exe')
    }
  }
}
$out | ForEach-Object { $_ }
"#;
    let Some(stdout) = process::ps_output(script, 8) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in stdout.lines() {
        let Some(parsed) = process::parse_windows_display_icon(line) else {
            continue;
        };
        if process::is_self_image_name(&parsed) {
            continue;
        }
        if !is_codebuddy_cn_windows_exe(&parsed) {
            continue;
        }
        let pb = PathBuf::from(parsed);
        if !out.iter().any(|e| e == &pb) {
            out.push(pb);
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn windows_cn_exe_path_resolved() -> Option<PathBuf> {
    if let Some(p) = windows_cn_running_exe() {
        persist_cn_app_cache(&p);
        return Some(p);
    }
    if let Some(cached) = load_codebuddy_cn_app_cache() {
        if is_existing_cn_exe(&cached) {
            return Some(cached);
        }
        clear_codebuddy_cn_app_cache();
    }
    for p in windows_cn_registry_exe_candidates() {
        if is_existing_cn_exe(&p) {
            persist_cn_app_cache(&p);
            return Some(p);
        }
    }
    let local = std::env::var("LOCALAPPDATA").ok();
    let pf = std::env::var("PROGRAMFILES").ok();
    let pf86 = std::env::var("PROGRAMFILES(X86)").ok();
    let user = std::env::var("USERNAME").ok();
    let drives = process::existing_windows_drives();
    for p in windows_cn_fallback_exe_candidates(
        local.as_deref(),
        pf.as_deref(),
        pf86.as_deref(),
        user.as_deref(),
        &drives,
    ) {
        if is_existing_cn_exe(&p) {
            persist_cn_app_cache(&p);
            return Some(p);
        }
    }
    None
}

#[cfg_attr(
    not(any(test, not(any(target_os = "macos", target_os = "windows")))),
    allow(dead_code)
)]
fn linux_cmdline_is_codebuddy_cn(cmdline: &str) -> bool {
    let lower = cmdline.to_ascii_lowercase();
    if lower.contains("wb-switch") || lower.contains("workbuddy-switch") {
        return false;
    }
    if lower.contains("crashpad") || lower.contains("--type=") {
        return false;
    }
    cmdline.contains("CodeBuddy CN")
        || lower.contains("workbuddy code cn")
        || lower.contains("codebuddy-cn")
        || lower.contains("codebuddycn")
        // deb 包把二进制装成 buddycn（/usr/share/buddycn/buddycn），
        // 只认 codebuddy-* 会漏掉这种打包方式。
        || lower.contains("buddycn")
}

/// Linux 可执行文件名是否属于 CN 客户端。
///
/// 各发行包命名不统一：deb 是 `buddycn`，也有 `codebuddy-cn` / `codebuddycn`，
/// AppImage 常见 `CodeBuddy-CN-1.2.3.AppImage`。统一去掉分隔符再比前缀，
/// 这样 `CodeBuddy_CN.AppImage` 一类写法也能命中；国际版 `codebuddy` /
/// `workbuddy` 不匹配。
fn linux_exe_name_matches_cn(name: &str) -> bool {
    let normalized: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    normalized.starts_with("codebuddycn") || normalized.starts_with("buddycn")
}

#[cfg_attr(
    not(any(test, not(any(target_os = "macos", target_os = "windows")))),
    allow(dead_code)
)]
fn linux_exe_is_codebuddy_cn(exe: &Path) -> bool {
    exe.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.trim())
        .map(linux_exe_name_matches_cn)
        .unwrap_or(false)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn linux_codebuddy_cn_pids() -> Vec<u32> {
    let self_pid = std::process::id();
    let mut pids = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let pid: u32 = match entry.file_name().to_string_lossy().parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if pid == self_pid {
            continue;
        }
        if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            if linux_exe_is_codebuddy_cn(&exe) {
                pids.push(pid);
                continue;
            }
        }
        let cmdline = match std::fs::read(format!("/proc/{pid}/cmdline")) {
            Ok(bytes) if !bytes.is_empty() => String::from_utf8_lossy(&bytes).replace('\0', " "),
            _ => continue,
        };
        if linux_cmdline_is_codebuddy_cn(&cmdline) {
            pids.push(pid);
        }
    }
    pids
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn wait_linux_pids_gone(pids: &[u32], timeout: Duration) -> Vec<u32> {
    if pids.is_empty() {
        return Vec::new();
    }
    let deadline = Instant::now() + timeout;
    loop {
        let alive: Vec<u32> = pids
            .iter()
            .copied()
            .filter(|pid| Path::new(&format!("/proc/{pid}")).exists())
            .collect();
        if alive.is_empty() || Instant::now() >= deadline {
            return alive;
        }
        std::thread::sleep(Duration::from_millis(400));
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn kill_linux_pids(pids: &[u32], signal: &str) {
    if pids.is_empty() {
        return;
    }
    let owned: Vec<String> = std::iter::once(signal.to_string())
        .chain(pids.iter().map(|pid| pid.to_string()))
        .collect();
    let args: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
    let _ = run_cmd("kill", &args, 10);
}

/// Linux 可执行文件名候选（按顺序在 PATH 里查找）。
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const LINUX_CN_EXE_NAMES: &[&str] = &["buddycn", "codebuddy-cn", "codebuddycn"];

/// Linux: 按 XDG 规则列出 applications 目录（用户级在前，用户条目可覆盖系统条目）。
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn linux_application_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| Some(home_dir().join(".local/share")));
    if let Some(data_home) = data_home {
        dirs.push(data_home.join("applications"));
        // flatpak 把导出的条目放在这里，不在 XDG_DATA_DIRS 里。
        dirs.push(data_home.join("flatpak/exports/share/applications"));
    }
    let data_dirs = std::env::var("XDG_DATA_DIRS")
        .unwrap_or_else(|_| "/usr/local/share:/usr/share".to_string());
    for base in data_dirs.split(':').filter(|s| !s.is_empty()) {
        dirs.push(Path::new(base).join("applications"));
    }
    // snap 导出的 .desktop 固定在这里，同样不在 XDG_DATA_DIRS 里。
    dirs.push(PathBuf::from("/var/lib/snapd/desktop/applications"));
    dirs
}

/// 按 shell 规则切分 .desktop 的 `Exec=`（双引号 / 反斜杠转义）。
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn linux_split_exec(exec: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = exec.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else {
                    current.push(c);
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                c => current.push(c),
            },
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// 取 `Exec=` 里的启动程序：跳过 `env VAR=x` 前缀与 `%F`/`%U` 一类字段码。
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn linux_exec_program(exec: &str) -> Option<String> {
    let mut tokens = linux_split_exec(exec);
    while let Some(first) = tokens.first() {
        if first == "env" || first.contains('=') {
            tokens.remove(0);
        } else {
            break;
        }
    }
    tokens.into_iter().next()
}

/// 从单个 .desktop 条目解析 CN 的启动命令；不是 CN、是 URL handler 或程序不存在时返回 None。
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn linux_cn_exe_from_desktop_entry(path: &Path) -> Option<PathBuf> {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let text = std::fs::read_to_string(path).ok()?;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Name=") {
            name.get_or_insert_with(|| value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("Exec=") {
            exec.get_or_insert_with(|| value.trim().to_string());
        }
    }
    // 非本地化 `Name=` 才算数：本地化条目与主条目指向同一个程序。
    let name = name?;
    let is_cn_name = name.eq_ignore_ascii_case("CodeBuddy CN")
        || stem.starts_with("buddycn")
        || stem.starts_with("codebuddy-cn")
        || stem.starts_with("codebuddycn");
    if !is_cn_name {
        return None;
    }
    let exec = exec?;
    // URL handler 条目同样是 CN 的，但需要带 URL 参数才能启动主程序。
    if stem.contains("url-handler") || exec.contains("--open-url") {
        return None;
    }
    let program = linux_exec_program(&exec)?;
    let program_path = if program.contains('/') {
        PathBuf::from(program)
    } else {
        linux_which(&program)?
    };
    program_path.is_file().then_some(program_path)
}

/// 在 PATH 里查找可执行文件（不依赖 which 命令）。
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn linux_which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// Linux 上 CN 可执行文件的候选路径，按可信度排序。
///
/// 第一优先级是 XDG 桌面条目：它与打包方式无关（deb / snap / flatpak / 做过桌面集成的
/// AppImage 都会导出 .desktop），且直接给出真正的启动命令——例如 deb 包
/// `buddycn.desktop` 的 `Exec=/usr/share/buddycn/bin/buddycn %F`，而旧实现只找
/// `/usr/bin/codebuddy-cn`，在真实发行包上必然落空。
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn linux_cn_exe_candidates() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    let mut desktop_entries: Vec<PathBuf> = Vec::new();
    for dir in linux_application_dirs() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            // 先按文件名粗筛，避免逐个读入上百个无关条目。
            let stem = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if stem.contains("buddy") {
                desktop_entries.push(path);
            }
        }
    }
    desktop_entries.sort();
    for entry in desktop_entries {
        if let Some(exe) = linux_cn_exe_from_desktop_entry(&entry) {
            candidates.push(exe);
        }
    }

    for name in LINUX_CN_EXE_NAMES {
        if let Some(path) = linux_which(name) {
            candidates.push(path);
        }
    }

    candidates.extend(
        [
            "/usr/bin/buddycn",
            "/usr/share/buddycn/bin/buddycn",
            "/usr/share/buddycn/buddycn",
            "/usr/local/bin/buddycn",
            "/usr/bin/codebuddy-cn",
            "/usr/local/bin/codebuddy-cn",
            "/opt/codebuddy-cn/codebuddy-cn",
            "/opt/buddycn/buddycn",
        ]
        .iter()
        .map(PathBuf::from),
    );

    let mut deduped: Vec<PathBuf> = Vec::new();
    for candidate in candidates {
        if !deduped.contains(&candidate) {
            deduped.push(candidate);
        }
    }
    deduped
}

/// 解析 CodeBuddy CN 应用路径（macOS: .app bundle；Windows: exe）。
pub fn codebuddy_cn_app_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        macos_cn_app_path_resolved()
    }
    #[cfg(target_os = "windows")]
    {
        windows_cn_exe_path_resolved()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Some(cached) = load_codebuddy_cn_app_cache() {
            if cached.is_file() && linux_exe_is_codebuddy_cn(&cached) {
                return Some(cached);
            }
            clear_codebuddy_cn_app_cache();
        }
        for path in linux_cn_exe_candidates() {
            if path.is_file() && linux_exe_is_codebuddy_cn(&path) {
                persist_cn_app_cache(&path);
                return Some(path);
            }
        }
        None
    }
}

/// CodeBuddy CN 是否在运行（footer 语义 = GUI 主进程）。
pub fn is_codebuddy_cn_running() -> bool {
    #[cfg(target_os = "macos")]
    {
        let resolved = macos_cn_app_path_resolved();
        let patterns = macos_cn_main_patterns(resolved.as_deref());
        !process::macos_pids_by_patterns(&patterns).is_empty()
    }
    #[cfg(target_os = "windows")]
    {
        !windows_cn_process_rows().is_empty()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        !linux_codebuddy_cn_pids().is_empty()
    }
}

#[cfg(target_os = "macos")]
fn close_codebuddy_cn_macos(timeout_secs: i64) -> Result<(), String> {
    let started = Instant::now();
    let timeout = Duration::from_secs(timeout_secs.max(1) as u64);
    let resolved = macos_cn_app_path_resolved();
    let main_patterns = macos_cn_main_patterns(resolved.as_deref());
    let bundle_patterns = macos_cn_bundle_patterns(resolved.as_deref());
    let remaining = || {
        timeout
            .saturating_sub(started.elapsed())
            .max(Duration::from_millis(100))
    };

    let quit_script = format!("quit app id \"{MACOS_BUNDLE_ID}\"");
    let quit = run_cmd("osascript", &["-e", quit_script.as_str()], 10);
    match quit {
        Some(out) if !out.status.success() => {
            eprintln!(
                "[codebuddy-cn-ide] osascript quit failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        None => eprintln!("[codebuddy-cn-ide] osascript quit timed out"),
        _ => {}
    }

    let graceful = Duration::from_secs(8).min(remaining());
    let _ = process::wait_macos_main_gone(&main_patterns, graceful);

    let bundle_pids = process::macos_pids_by_patterns(&bundle_patterns);
    if !bundle_pids.is_empty() {
        eprintln!(
            "[codebuddy-cn-ide] killing {} bundle process(es)…",
            bundle_pids.len()
        );
        process::kill_macos_pids(&bundle_pids);
    }

    let leftover = process::wait_macos_patterns_empty(&bundle_patterns, remaining());
    if leftover.is_empty() {
        return Ok(());
    }
    let pids: Vec<String> = leftover.iter().map(|pid| pid.to_string()).collect();
    Err(format!(
        "CodeBuddy CN 进程无法完全关闭（残留进程: {}）。请手动执行: kill -9 {}",
        pids.join(", "),
        pids.join(" ")
    ))
}

#[cfg(target_os = "windows")]
fn close_codebuddy_cn_windows(timeout_secs: i64) -> Result<(), String> {
    let rows = windows_cn_process_rows();
    if rows.is_empty() {
        return Ok(());
    }
    let pids: Vec<u32> = rows.iter().map(|r| r.pid).collect();
    for pid in &pids {
        let pid_s = pid.to_string();
        let _ = run_cmd("taskkill", &["/PID", &pid_s, "/T"], 10);
    }

    let started = Instant::now();
    let timeout = Duration::from_secs(timeout_secs.max(1) as u64);
    let graceful_budget = Duration::from_secs(8).min(timeout);
    let remaining = process::wait_windows_pids_gone(&pids, graceful_budget);
    if remaining.is_empty() {
        return Ok(());
    }

    for pid in &remaining {
        let pid_s = pid.to_string();
        let _ = run_cmd("taskkill", &["/PID", &pid_s, "/T", "/F"], 10);
    }
    let rest = timeout
        .saturating_sub(started.elapsed())
        .max(Duration::from_secs(1));
    let leftover = process::wait_windows_pids_gone(&remaining, rest);
    if leftover.is_empty() {
        return Ok(());
    }
    Err("CodeBuddy CN 进程无法关闭，请手动结束 CodeBuddy CN 进程".to_string())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn close_codebuddy_cn_linux(timeout_secs: i64) -> Result<(), String> {
    let pids = linux_codebuddy_cn_pids();
    if pids.is_empty() {
        return Ok(());
    }
    kill_linux_pids(&pids, "-15");
    let timeout = Duration::from_secs(timeout_secs.max(1) as u64);
    let graceful = Duration::from_secs(8).min(timeout);
    let remaining = wait_linux_pids_gone(&pids, graceful);
    if remaining.is_empty() {
        return Ok(());
    }
    kill_linux_pids(&remaining, "-9");
    let rest = timeout.saturating_sub(graceful).max(Duration::from_secs(1));
    let leftover = wait_linux_pids_gone(&remaining, rest);
    if leftover.is_empty() {
        return Ok(());
    }
    Err(format!(
        "CodeBuddy CN 进程无法关闭（残留进程: {}）。请手动执行: kill -9 {}",
        leftover
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        leftover
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    ))
}

pub fn close_codebuddy_cn(timeout_secs: i64) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        close_codebuddy_cn_macos(timeout_secs)
    }
    #[cfg(target_os = "windows")]
    {
        close_codebuddy_cn_windows(timeout_secs)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        close_codebuddy_cn_linux(timeout_secs)
    }
}

#[cfg(target_os = "macos")]
fn validate_macos_cn_startup(app: &Path) -> Result<(), String> {
    let main_patterns = macos_cn_main_patterns(Some(app));
    let deadline = Instant::now() + Duration::from_secs(30);
    let sustain = Duration::from_secs(10);
    let mut seen_at: Option<Instant> = None;
    while Instant::now() < deadline {
        let now = Instant::now();
        let alive = !process::macos_pids_by_patterns(&main_patterns).is_empty();
        if alive {
            match seen_at {
                None => seen_at = Some(now),
                Some(start) => {
                    if now.duration_since(start) >= sustain {
                        return Ok(());
                    }
                }
            }
        } else if seen_at.is_some() {
            return Err(format!(
                "CodeBuddy CN 启动后立即退出（疑似残留单例锁）。请先手动打开一次 CodeBuddy CN（路径: {}）",
                app.display()
            ));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(format!(
        "启动 CodeBuddy CN 超时，未能确认运行（路径: {}）。请先手动打开一次 CodeBuddy CN。",
        app.display()
    ))
}

#[cfg(target_os = "macos")]
fn launch_codebuddy_cn_macos() -> Result<(), String> {
    let app = macos_cn_app_path_resolved().ok_or_else(|| {
        "未找到 CodeBuddy CN 应用（尝试路径: /Applications/CodeBuddy CN.app）。请先手动打开一次 CodeBuddy CN 后重试。".to_string()
    })?;
    if !process::is_app_bundle(&app) {
        return Err(format!(
            "未找到 CodeBuddy CN 应用（尝试路径: {}）。请先手动打开一次 CodeBuddy CN 后重试。",
            app.display()
        ));
    }

    let bundle_patterns = macos_cn_bundle_patterns(Some(&app));
    let bundle_pids = process::macos_pids_by_patterns(&bundle_patterns);
    if !bundle_pids.is_empty() {
        process::kill_macos_pids(&bundle_pids);
        let _ = process::wait_macos_patterns_empty(&bundle_patterns, Duration::from_secs(5));
    }

    let app_lossy = app.to_string_lossy();
    let open = run_cmd(
        "open",
        &["-n", "-a", app_lossy.as_ref(), "--args", "--new-window"],
        10,
    );
    match open {
        Some(out) if out.status.success() => {}
        Some(out) => {
            let reason = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let reason = if reason.is_empty() {
                format!("open 退出码 {}", out.status.code().unwrap_or(-1))
            } else {
                reason
            };
            return Err(format!(
                "启动 CodeBuddy CN 失败: {reason}（路径: {}）",
                app.display()
            ));
        }
        None => {
            return Err(format!(
                "启动 CodeBuddy CN 失败: open 超时（路径: {}）",
                app.display()
            ));
        }
    }

    validate_macos_cn_startup(&app)
}

pub fn launch_codebuddy_cn() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        launch_codebuddy_cn_macos()
    }
    #[cfg(target_os = "windows")]
    {
        let exe = windows_cn_exe_path_resolved().ok_or_else(|| {
            "未找到 CodeBuddy CN 程序（尝试路径: %LOCALAPPDATA%\\Programs\\CodeBuddy CN\\CodeBuddy CN.exe）。请在 Windows 上打开 CodeBuddy CN 后重试。".to_string()
        })?;
        if !is_existing_cn_exe(&exe) {
            return Err(format!(
                "未找到 CodeBuddy CN 程序（尝试路径: {}）。请在 Windows 上打开 CodeBuddy CN 后重试。",
                exe.display()
            ));
        }
        persist_cn_app_cache(&exe);
        process::cmd_builder(&exe)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("启动 CodeBuddy CN 失败: {e}（路径: {}）", exe.display()))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let exe = codebuddy_cn_app_path().ok_or_else(|| {
            "未找到 CodeBuddy CN 可执行文件。已查过桌面条目（.desktop 的 Exec）与常见路径：/usr/bin/buddycn、/usr/share/buddycn/bin/buddycn、/usr/bin/codebuddy-cn。请先手动打开一次 CodeBuddy CN。".to_string()
        })?;
        process::cmd_builder(&exe)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("启动 CodeBuddy CN 失败: {e}（路径: {}）", exe.display()))?;
        Ok(())
    }
}

/// 状态：是否安装、是否运行、当前账号（仅来自本地状态文件 + 账号库，不读取钥匙串）。
pub fn status() -> Value {
    let data_dir = codebuddy_cn_data_dir();
    let db_path = codebuddy_cn_state_db_path();
    // `installed` 只表示"存在可运行的客户端"。数据目录存在不能算已安装——
    // 只读探测不再建目录（issue #91），残留空目录也不应误报「已接入」；
    // 是否有残留数据由 dataDir / dbExists 表达。
    let installed = codebuddy_cn_app_path().is_some();
    let db_exists = db_path.as_ref().map(|p| p.exists()).unwrap_or(false);
    let running = is_codebuddy_cn_running();
    // 登录态 = `state.vscdb` 里是否存在会话 secret 行：只查 key、不解密（macOS 解密会弹
    // 钥匙串授权，绝不能进这条轮询路径）。查询失败/文件不存在一律 false，仅用于文案与入口判定。
    let logged_in = has_secret_row_for(&CODEBUDDY_CN_TARGET, data_dir.as_deref()).unwrap_or(false);

    let mut active_account_id = active_account_id_from_state();
    let mut active_account_name: Option<String> = None;

    if let Some(id) = active_account_id.clone() {
        if let Some(acc) = account::find_account(&id) {
            active_account_name = Some(account::account_display_name(&acc));
        } else {
            // 状态文件有记录但账号库已无此账号：视为未检测到，不回退读取钥匙串
            active_account_id = None;
        }
    }

    json!({
        "installed": installed,
        "running": running,
        "loggedIn": logged_in,
        "dataDir": data_dir.map(|p| p.to_string_lossy().to_string()),
        "dbPath": db_path.map(|p| p.to_string_lossy().to_string()),
        "dbExists": db_exists,
        "appPath": codebuddy_cn_app_path().map(|p| p.to_string_lossy().to_string()),
        "activeAccountId": active_account_id,
        "activeAccountName": active_account_name,
        "detectedFrom": "state",
        "statePath": state_path().to_string_lossy(),
    })
}

/// 切换 CodeBuddy CN IDE 账号：关进程 → 注入 secret → 启动。
pub fn switch_account(account_id: &str, restart: bool) -> Result<Value, String> {
    let (acc, data_dir) = validate_switch_target(account_id)?;

    if restart {
        eprintln!("[codebuddy-cn-ide] closing CodeBuddy CN…");
        close_codebuddy_cn(20)?;
    }

    inject_session_and_finish(account_id, &acc, &data_dir, restart)
}

/// 切换前置校验：本地同步当前 IDE 明文登录态 + 账号存在 + 凭据新鲜度校验 +
/// `access_token` 非空 + 用户数据目录存在。返回账号条目与数据目录。
///
/// 必须在关闭 IDE **之前**执行：账号不存在、token 为空、凭据已落后于在线登录态、
/// 数据目录缺失这类「无论怎么关都注定失败」的目标，不该让用户的 IDE 被关掉。
/// 同步动作只读本机 IDE 明文登录文件并写账号库，不联网、不刷新、不访问刷新接口。
pub(crate) fn validate_switch_target(account_id: &str) -> Result<(Value, PathBuf), String> {
    // 先同步当前 IDE 登录态：若目标正是当前 IDE 账号，账号库凭据会在此刻更新为最新明文。
    let (_sync_report, ide_creds) = sync_current_credentials_inner();
    let acc =
        account::find_account(account_id).ok_or_else(|| format!("账号不存在: {account_id}"))?;
    if account::is_envelope(&acc, "access_token") {
        return Err(
            "账号 access_token 为加密信封，无法直接写入 IDE；请先在 IDE 中登录该账号并完成明文同步"
                .to_string(),
        );
    }
    let token = get_str(&acc, "access_token")
        .ok_or_else(|| "账号缺少 access_token，无法注入 CodeBuddy CN".to_string())?;
    if token.is_empty() {
        return Err("账号 access_token 为空".to_string());
    }
    let wb_live = auth_file::live_auth_snapshot(account::variant_of(&acc));
    if let Some(reason) = switch_guard_reason(&acc, ide_creds.as_ref(), wb_live.as_ref()) {
        return Err(format!(
            "已阻止切换：{reason}。本次未关闭 IDE，也未写入任何凭据。"
        ));
    }

    let data_dir =
        codebuddy_cn_data_dir().ok_or_else(|| "无法定位 CodeBuddy CN 数据目录".to_string())?;
    if !data_dir.exists() {
        return Err(format!(
            "未找到 CodeBuddy CN 用户数据目录（{}）。请先手动打开 CodeBuddy CN 并登录一次。",
            data_dir.display()
        ));
    }
    Ok((acc, data_dir))
}

/// 「已可切换」后执行：注入 secret → 记录当前账号 → 按需重启（关闭动作由调用方负责）。
///
/// 会话复制等前置写入完成后调用的就是这一步，因此它不碰进程关闭逻辑。
pub(crate) fn inject_session_and_finish(
    account_id: &str,
    acc: &Value,
    data_dir: &Path,
    restart: bool,
) -> Result<Value, String> {
    let session = build_session_json(acc);
    eprintln!("[codebuddy-cn-ide] injecting secret…");
    let db_path = inject_codebuddy_cn_secret(&session, Some(data_dir)).map_err(|err| {
        if err.contains("Safe Storage") || err.contains("Keychain") {
            format!(
                "注入登录状态失败：{err}\n\n请先手动打开 CodeBuddy CN 并登录一次，确保 Keychain 中存在「CodeBuddy CN Safe Storage」条目后再试。"
            )
        } else {
            err
        }
    })?;

    set_active_account_id(account_id)?;

    if restart {
        eprintln!("[codebuddy-cn-ide] launching CodeBuddy CN…");
        launch_codebuddy_cn()?;
    }

    Ok(json!({
        "ok": true,
        "account": account::account_display_name(acc),
        "accountId": account_id,
        "dbPath": db_path.to_string_lossy(),
        "restarted": restart,
        "message": if restart {
            format!("已切换 CodeBuddy IDE 到 {} 并重启", account::account_display_name(acc))
        } else {
            format!("已写入 CodeBuddy IDE 凭据（{}）；请手动重启 CodeBuddy CN 生效", account::account_display_name(acc))
        },
    }))
}

/// 当前 CodeBuddy CN IDE 登录账号的 uid（用于定位可复制的会话目录）。
///
/// 优先从本机 IDE 登录 secret 解析 uid（与切号注入的是同一处真相）；不可用时回退到
/// 本地状态文件记录的账号 id → 账号库 uid。任一来源都拿不到时返回 `None`（调用方据此给出空态）。
pub fn active_cn_ide_uid() -> Option<String> {
    if let Ok(Some(secret)) = read_codebuddy_cn_secret(None) {
        if let Some((Some(uid), _token)) = parse_token_from_secret(&secret) {
            let uid = uid.trim().to_string();
            if !uid.is_empty() {
                return Some(uid);
            }
        }
    }
    active_account_id_from_state()
        .and_then(|id| account::find_account(&id))
        .and_then(|acc| get_str(&acc, "uid"))
}

/// 从本机 CN IDE 读取当前 token；若能匹配账号库则返回匹配信息（不新建账号）。
pub fn detect_current_account() -> Result<Value, String> {
    let secret = read_codebuddy_cn_secret(None)?;
    let Some(secret) = secret else {
        return Ok(json!({
            "ok": true,
            "found": false,
            "message": "本机 CodeBuddy CN 未找到登录 secret",
        }));
    };
    let Some((uid, token)) = parse_token_from_secret(&secret) else {
        return Err("本地 CodeBuddy CN 登录信息解析失败".to_string());
    };
    if let Some(acc) = match_account_for_token(uid.as_deref(), &token) {
        let id = get_str(&acc, "id").unwrap_or_default();
        let _ = set_active_account_id(&id);
        // 检测成功顺带做本地明文凭据同步（只读共享 `.info`，不联网、不刷新）。
        let sync = sync_current_credentials();
        let latest = account::find_account(&id).unwrap_or(acc);
        return Ok(json!({
            "ok": true,
            "found": true,
            "matched": true,
            "accountId": id,
            "account": account::account_meta(&latest),
            "uid": uid,
            "credentialSync": sync,
        }));
    }
    Ok(json!({
        "ok": true,
        "found": true,
        "matched": false,
        "uid": uid,
        "message": "本机已登录 CodeBuddy CN，但账号库中无匹配账号；可先用「从本机导入」或扫码登录同步账号后再切换。",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_json_includes_uid_plus_token() {
        let acc = json!({
            "uid": "u-42",
            "nickname": "测试",
            "access_token": "tok-abc",
            "refresh_token": "rt-1",
            "domain": "www.codebuddy.cn",
            "expiresAt": 1234567890_i64,
        });
        let s = build_session_json(&acc);
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["accessToken"], "u-42+tok-abc");
        assert_eq!(v["token"], "tok-abc");
        assert_eq!(v["auth"]["accessToken"], "tok-abc");
        assert_eq!(v["account"]["uid"], "u-42");
        assert_eq!(v["id"], "Tencent-Cloud.genie-ide-cn");
    }

    #[test]
    fn session_json_writes_relative_expiry_and_real_refresh_timestamps() {
        let now = now_ms();
        let acc = json!({
            "uid": "u-42",
            "access_token": "tok-abc",
            "refresh_token": "rt-1",
            "expiresAt": now + 3_600_000,
            "refreshExpiresAt": now + 7_200_000,
            "refreshedAt": now - 10_000,
            "auth_raw": {
                "sessionState": "sess-1",
                "scope": "openid profile offline_access"
            },
        });
        let v: Value = serde_json::from_str(&build_session_json(&acc)).unwrap();
        let auth = &v["auth"];
        assert!((3598..=3600).contains(&auth["expiresIn"].as_i64().unwrap()));
        assert!((7198..=7200).contains(&auth["refreshExpiresIn"].as_i64().unwrap()));
        assert_eq!(auth["expiresAt"], now + 3_600_000);
        assert_eq!(auth["refreshExpiresAt"], now + 7_200_000);
        assert_eq!(auth["lastRefreshTime"], now - 10_000);
        assert_eq!(auth["sessionState"], "sess-1");
        assert_eq!(auth["scope"], "openid profile offline_access");
        // 相对秒数不得回退成绝对时间戳。
        assert!(auth["expiresIn"].as_i64().unwrap() < auth["expiresAt"].as_i64().unwrap());
    }

    #[test]
    fn parse_token_from_uid_plus_form() {
        let (uid, token) = parse_token_from_secret("uid-1+ACCESS").unwrap();
        assert_eq!(uid.as_deref(), Some("uid-1"));
        assert_eq!(token, "ACCESS");
    }

    #[test]
    fn parse_token_from_session_json() {
        let secret = r#"{"token":"T1","accessToken":"u9+T1","account":{"uid":"u9"}}"#;
        let (uid, token) = parse_token_from_secret(secret).unwrap();
        assert_eq!(uid.as_deref(), Some("u9"));
        assert_eq!(token, "T1");
    }

    #[test]
    fn secret_key_helper_reexported_path() {
        let key = crate::modules::vscode_cn_inject::secret_storage_item_key();
        assert!(key.contains("planning-genie.new.accessTokencn"));
        assert!(key.starts_with("secret://"));
    }

    #[test]
    fn cn_image_name_is_exact_not_international_codebuddy() {
        assert!(is_codebuddy_cn_image_name("CodeBuddy CN.exe"));
        assert!(is_codebuddy_cn_image_name("codebuddy cn"));
        assert!(is_codebuddy_cn_image_name("WorkBuddy Code CN.exe"));
        assert!(is_codebuddy_cn_image_name("workbuddy code cn"));
        assert!(is_codebuddy_cn_image_name(
            r"D:\Users\demo\AppData\Local\Programs\CodeBuddy CN\CodeBuddy CN.exe"
        ));
        assert!(is_codebuddy_cn_image_name(
            r"D:\Users\demo\AppData\Local\Programs\WorkBuddy Code CN\WorkBuddy Code CN.exe"
        ));
        assert!(!is_codebuddy_cn_image_name("CodeBuddy.exe"));
        assert!(!is_codebuddy_cn_image_name("CodeBuddy"));
        assert!(!is_codebuddy_cn_image_name("WorkBuddy Code.exe"));
        assert!(!is_codebuddy_cn_image_name("WorkBuddy.exe"));
        assert!(!is_codebuddy_cn_image_name("workbuddy-switch.exe"));
        assert!(!is_codebuddy_cn_image_name("wb-switch"));
        assert!(is_codebuddy_cn_windows_exe(
            r"C:\Users\demo\AppData\Local\Programs\CodeBuddy CN\CodeBuddy.exe"
        ));
        assert!(is_codebuddy_cn_windows_exe(
            r"C:\Users\demo\AppData\Local\Programs\WorkBuddy Code CN\WorkBuddy Code CN.exe"
        ));
        assert!(!is_codebuddy_cn_windows_exe(
            r"C:\Users\demo\AppData\Local\Programs\CodeBuddy\CodeBuddy.exe"
        ));
        assert!(!is_codebuddy_cn_windows_exe(
            r"C:\Users\demo\AppData\Local\Programs\WorkBuddy Code\WorkBuddy Code.exe"
        ));
    }

    #[test]
    fn windows_cn_rows_drop_self_international_and_crashpad() {
        let stdout = "\
1001|workbuddy-switch|C:\\apps\\workbuddy-switch.exe
1002|CodeBuddy|D:\\Programs\\CodeBuddy\\CodeBuddy.exe
1003|CodeBuddy CN|D:\\Users\\demo\\AppData\\Local\\Programs\\CodeBuddy CN\\CodeBuddy CN.exe
1004|crashpad_handler|C:\\x\\crashpad_handler.exe
1005|wb-switch|
1006|CodeBuddy|C:\\Users\\demo\\AppData\\Local\\Programs\\CodeBuddy CN\\CodeBuddy.exe
1007|WorkBuddy Code CN|C:\\Users\\demo\\AppData\\Local\\Programs\\WorkBuddy Code CN\\WorkBuddy Code CN.exe
1008|WorkBuddy Code|C:\\Users\\demo\\AppData\\Local\\Programs\\WorkBuddy Code\\WorkBuddy Code.exe
";
        let kept: Vec<u32> = process::parse_windows_process_rows(stdout)
            .into_iter()
            .filter(keep_windows_cn_row)
            .map(|row| row.pid)
            .collect();
        assert_eq!(kept, vec![1003, 1006, 1007]);
    }

    #[test]
    fn windows_cn_fallback_candidates_include_local_and_program_files() {
        let cands = windows_cn_fallback_exe_candidates(
            Some(r"C:\Users\demo\AppData\Local"),
            Some(r"C:\Program Files"),
            Some(r"C:\Program Files (x86)"),
            Some("demo"),
            &['C'],
        );
        let s: Vec<String> = cands
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert!(s
            .iter()
            .any(|p| p.contains("Programs") && p.contains("CodeBuddy CN.exe")));
        assert!(s.iter().any(|p| p.contains("Programs")
            && p.contains("WorkBuddy Code CN")
            && p.contains("WorkBuddy Code CN.exe")));
        assert!(s
            .iter()
            .any(|p| p.contains("CodeBuddy CN") && p.contains("CodeBuddy.exe")));
        assert!(s
            .iter()
            .any(|p| p.contains("Program Files") && p.contains("CodeBuddy CN.exe")));
        assert!(s
            .iter()
            .any(|p| p.contains("Program Files") && p.contains("WorkBuddy Code CN.exe")));
        assert!(!s
            .iter()
            .any(|p| { p.contains("CodeBuddy.exe") && !path_contains_codebuddy_cn_dir(p) }));
    }

    #[test]
    fn linux_cmdline_matcher_accepts_cn_not_switcher() {
        assert!(linux_cmdline_is_codebuddy_cn(
            "/opt/codebuddy-cn/codebuddy-cn --foo"
        ));
        assert!(linux_cmdline_is_codebuddy_cn("/usr/bin/CodeBuddy CN"));
        assert!(linux_cmdline_is_codebuddy_cn(
            "/opt/WorkBuddy Code CN/WorkBuddy Code CN"
        ));
        assert!(linux_exe_is_codebuddy_cn(Path::new(
            "/usr/bin/codebuddy-cn"
        )));
        assert!(!linux_cmdline_is_codebuddy_cn("/usr/bin/workbuddy-switch"));
        assert!(!linux_cmdline_is_codebuddy_cn(
            "/opt/codebuddy-cn/codebuddy-cn --type=gpu-process"
        ));
        assert!(!linux_exe_is_codebuddy_cn(Path::new("/usr/bin/codebuddy")));
    }

    #[test]
    fn linux_exe_matcher_accepts_real_package_names() {
        // deb 包（/usr/share/buddycn/buddycn）与 AppImage 命名都要认。
        assert!(linux_exe_is_codebuddy_cn(Path::new(
            "/usr/share/buddycn/buddycn"
        )));
        assert!(linux_exe_is_codebuddy_cn(Path::new(
            "/home/u/Applications/CodeBuddy_CN-1.2.3.AppImage"
        )));
        assert!(linux_exe_is_codebuddy_cn(Path::new(
            "/snap/bin/codebuddy-cn"
        )));
        assert!(linux_cmdline_is_codebuddy_cn(
            "/usr/share/buddycn/bin/buddycn --unity-launch"
        ));
        // 国际版与自家程序不算
        assert!(!linux_exe_is_codebuddy_cn(Path::new(
            "/opt/CodeBuddy/codebuddy"
        )));
        assert!(!linux_exe_is_codebuddy_cn(Path::new(
            "/opt/WorkBuddy/workbuddy"
        )));
        assert!(!linux_exe_is_codebuddy_cn(Path::new(
            "/home/u/Dev/workbuddy-switch/target/debug/wb-switch-rust"
        )));
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    #[test]
    fn linux_exec_program_drops_field_codes_and_env_prefix() {
        assert_eq!(
            linux_exec_program("/usr/share/buddycn/bin/buddycn %F").as_deref(),
            Some("/usr/share/buddycn/bin/buddycn")
        );
        assert_eq!(
            linux_exec_program("\"/opt/CodeBuddy CN/codebuddy-cn\" --flag %U").as_deref(),
            Some("/opt/CodeBuddy CN/codebuddy-cn")
        );
        assert_eq!(
            linux_exec_program("env FOO=1 /usr/bin/buddycn %U").as_deref(),
            Some("/usr/bin/buddycn")
        );
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    #[test]
    fn linux_desktop_entry_resolves_cn_and_skips_lookalikes() {
        let dir = std::env::temp_dir().join(format!("wb-cn-desktop-{}", uuid::Uuid::new_v4()));
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("buddycn");
        std::fs::write(&exe, b"#!/bin/sh\n").unwrap();
        let write = |name: &str, name_field: &str, exec: &str| {
            let path = dir.join(name);
            let body =
                format!("[Desktop Entry]\nType=Application\nName={name_field}\nExec={exec}\n");
            std::fs::write(&path, body).unwrap();
            path
        };

        // 真实 deb 包条目：Exec=/usr/share/buddycn/bin/buddycn %F
        let cn = write(
            "buddycn.desktop",
            "CodeBuddy CN",
            &format!("{} %F", exe.display()),
        );
        assert_eq!(linux_cn_exe_from_desktop_entry(&cn), Some(exe.clone()));

        // URL handler 同名同程序，但需要 URL 参数才能启动，不能当主入口
        let url = write(
            "buddycn-url-handler.desktop",
            "CodeBuddy CN - URL Handler",
            &format!("{} --open-url %U", exe.display()),
        );
        assert_eq!(linux_cn_exe_from_desktop_entry(&url), None);

        // 国际版 CodeBuddy 与自家 workbuddy-switch 都不算
        let intl = write(
            "codebuddy.desktop",
            "CodeBuddy",
            &format!("{} %U", exe.display()),
        );
        assert_eq!(linux_cn_exe_from_desktop_entry(&intl), None);
        let own = write(
            "workbuddy-switch.desktop",
            "workbuddy-switch",
            &format!("{} %U", exe.display()),
        );
        assert_eq!(linux_cn_exe_from_desktop_entry(&own), None);

        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 回归：真实发行包必须被发现并认成 CN。
    ///
    /// 只在装了 CN 桌面条目且条目可解析的机器上验证（CI 与未安装环境直接跳过）。
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    #[test]
    fn linux_finds_installed_cn_executable_from_desktop_entry() {
        let desktop_exe = linux_application_dirs().iter().find_map(|dir| {
            let entries = std::fs::read_dir(dir).ok()?;
            entries
                .flatten()
                .find_map(|entry| linux_cn_exe_from_desktop_entry(&entry.path()))
        });
        let Some(desktop_exe) = desktop_exe else {
            return;
        };
        assert!(
            linux_cn_exe_candidates().contains(&desktop_exe),
            "桌面条目指向的 {} 未出现在候选列表里",
            desktop_exe.display()
        );
        assert!(
            linux_exe_is_codebuddy_cn(&desktop_exe),
            "{} 未被认成 CodeBuddy CN",
            desktop_exe.display()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_cn_pattern_fallback_does_not_match_international_codebuddy() {
        assert_eq!(
            macos_cn_main_patterns(None),
            vec![
                "WorkBuddy Code CN.app/Contents/MacOS".to_string(),
                "CodeBuddy CN.app/Contents/MacOS".to_string(),
            ]
        );
        assert_eq!(
            macos_cn_bundle_patterns(None),
            vec![
                "WorkBuddy Code CN.app".to_string(),
                "CodeBuddy CN.app".to_string(),
            ]
        );
        assert_eq!(
            macos_cn_main_patterns(Some(Path::new("/Applications/CodeBuddy CN.app"))),
            vec!["/Applications/CodeBuddy CN.app/Contents/MacOS".to_string()]
        );
        let cands = macos_cn_app_candidates(Path::new("/Users/tester"));
        let s: Vec<String> = cands
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            s,
            vec![
                "/Applications/WorkBuddy Code CN.app".to_string(),
                "/Users/tester/Applications/WorkBuddy Code CN.app".to_string(),
                "/Applications/CodeBuddy CN.app".to_string(),
                "/Users/tester/Applications/CodeBuddy CN.app".to_string(),
            ]
        );
        assert!(!s
            .iter()
            .any(|p| p.ends_with("CodeBuddy.app") || p.ends_with("WorkBuddy Code.app")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_cn_ps_filter_excludes_self_and_international() {
        let self_pid = std::process::id();
        let stdout = format!(
            "{self_pid} /Applications/workbuddy-switch.app/Contents/MacOS/wb-switch\n\
             6001 /Applications/CodeBuddy CN.app/Contents/MacOS/CodeBuddy CN --foo\n\
             6002 /Applications/CodeBuddy.app/Contents/MacOS/CodeBuddy\n\
             6003 /bin/zsh -c 'echo CodeBuddy CN.app mention via wb-switch'\n\
             6004 /Applications/CodeBuddy CN.app/Contents/Resources/helper\n\
             6005 /Applications/WorkBuddy Code CN.app/Contents/MacOS/WorkBuddy Code CN --foo\n\
             6006 /Applications/WorkBuddy Code.app/Contents/MacOS/WorkBuddy Code --foo\n"
        );
        let main_kept = process::filter_ps_rows(&stdout, &macos_cn_main_patterns(None), self_pid);
        let main_pids: Vec<u32> = main_kept.iter().map(|(pid, _)| *pid).collect();
        assert_eq!(main_pids, vec![6001, 6005]);

        let bundle_kept =
            process::filter_ps_rows(&stdout, &macos_cn_bundle_patterns(None), self_pid);
        let bundle_pids: Vec<u32> = bundle_kept.iter().map(|(pid, _)| *pid).collect();
        assert_eq!(bundle_pids, vec![6001, 6004, 6005]);
    }

    fn test_creds(uid: &str, access: &str, refresh: &str, last: i64) -> IdeLoginCreds {
        IdeLoginCreds {
            uid: uid.to_string(),
            tokens: PlainAuthTokens {
                access_token: access.to_string(),
                refresh_token: Some(refresh.to_string()),
                token_type: Some("Bearer".to_string()),
                domain: Some("www.codebuddy.cn".to_string()),
                expires_at: Some(now_ms() + 86_400_000),
                refresh_expires_at: Some(now_ms() + 2 * 86_400_000),
                last_refresh_time: Some(last),
            },
            source: "shared-info",
            last_refresh_ms: last,
        }
    }

    #[test]
    fn parse_ide_shared_info_reads_plain_tokens_and_rejects_envelope() {
        let root = json!({
            "account": { "uid": "u-demo-1" },
            "auth": {
                "accessToken": "access-demo",
                "refreshToken": "refresh-demo",
                "tokenType": "Bearer",
                "domain": "www.codebuddy.cn",
                "expiresAt": 2000,
                "refreshExpiresAt": 3000,
                "lastRefreshTime": 1500
            }
        });
        let parsed = parse_ide_shared_info(&root, 999, "shared-info").unwrap();
        assert_eq!(parsed.uid, "u-demo-1");
        assert_eq!(parsed.tokens.access_token, "access-demo");
        assert_eq!(parsed.tokens.refresh_token.as_deref(), Some("refresh-demo"));
        assert_eq!(parsed.tokens.expires_at, Some(2000));
        assert_eq!(parsed.tokens.refresh_expires_at, Some(3000));
        assert_eq!(parsed.last_refresh_ms, 1500);
        assert_eq!(parsed.source, "shared-info");

        let envelope = json!({
            "account": { "uid": "u-demo-1" },
            "auth": {
                "accessToken": { "$wbEncrypted": true, "envelope": "demo" },
                "refreshToken": "refresh-demo"
            }
        });
        assert!(
            parse_ide_shared_info(&envelope, 1, "shared-info").is_none(),
            "加密信封不得当明文同步"
        );
    }

    #[test]
    fn apply_ide_creds_updates_store_and_keeps_newer_store_tokens() {
        let mut accounts = vec![
            json!({
                "id": "a-demo-1",
                "uid": "u-demo-1",
                "access_token": "old-access",
                "refresh_token": "old-refresh",
                "expiresAt": 1,
                "refreshedAt": 100,
                "needs_relogin": true,
                "needs_relogin_reason": "401"
            }),
            json!({
                "id": "a-demo-2",
                "uid": "u-demo-2",
                "access_token": "other-access",
                "refresh_token": "other-refresh",
                "refreshedAt": 999
            }),
        ];
        let newer = test_creds("u-demo-1", "new-access", "new-refresh", 200);
        let (index, outcome) = apply_ide_creds_to_accounts(&mut accounts, &newer).unwrap();
        assert_eq!(index, 0);
        assert_eq!(outcome, CredentialSyncOutcome::Updated);
        assert_eq!(accounts[0]["access_token"], "new-access");
        assert_eq!(accounts[0]["refresh_token"], "new-refresh");
        assert_eq!(accounts[0]["refreshedAt"], 200);
        assert!(accounts[0].get("needs_relogin").is_none());
        assert!(accounts[0].get("needs_relogin_reason").is_none());
        assert_eq!(accounts[1]["access_token"], "other-access");

        let older = test_creds("u-demo-1", "older-access", "older-refresh", 150);
        let (_, outcome) = apply_ide_creds_to_accounts(&mut accounts, &older).unwrap();
        assert_eq!(outcome, CredentialSyncOutcome::KeptNewerStore);
        assert_eq!(accounts[0]["access_token"], "new-access");

        let same = test_creds("u-demo-1", "new-access", "new-refresh", 200);
        let (_, outcome) = apply_ide_creds_to_accounts(&mut accounts, &same).unwrap();
        assert_eq!(outcome, CredentialSyncOutcome::AlreadyCurrent);

        let missing = test_creds("u-demo-404", "x", "y", 999);
        assert!(apply_ide_creds_to_accounts(&mut accounts, &missing).is_none());
    }

    #[test]
    fn switch_guard_blocks_stale_live_credentials_and_allows_safe_cases() {
        let future = now_ms() + 86_400_000;
        let ide = test_creds("u-demo-1", "ide-access", "ide-refresh", 300);

        // 目标 = 当前 IDE 账号但库内仍是旧 token：阻止，提醒同步未生效。
        let stale_ide = json!({
            "uid": "u-demo-1",
            "access_token": "old-access",
            "refreshedAt": 200,
            "expiresAt": future
        });
        let reason = switch_guard_reason(&stale_ide, Some(&ide), None).expect("应阻止");
        assert!(reason.contains("当前 IDE 登录账号"), "{reason}");

        // 同步后（token 与时间一致）放行。
        let synced_ide = json!({
            "uid": "u-demo-1",
            "access_token": "ide-access",
            "refreshedAt": 300,
            "expiresAt": future
        });
        assert!(switch_guard_reason(&synced_ide, Some(&ide), None).is_none());

        // 目标 = WorkBuddy 当前在线账号且库内更旧：阻止，提示可能掉线。
        let live = json!({
            "account": { "uid": "u-demo-1" },
            "auth": { "lastRefreshTime": 400 }
        });
        let stale_wb = json!({
            "uid": "u-demo-1",
            "access_token": "any",
            "refreshedAt": 350,
            "expiresAt": future
        });
        let reason = switch_guard_reason(&stale_wb, None, Some(&live)).expect("应阻止");
        assert!(reason.contains("WorkBuddy 在线"), "{reason}");

        // 库内不早于在线刷新时间则放行。
        let fresh_wb = json!({
            "uid": "u-demo-1",
            "access_token": "any",
            "refreshedAt": 400,
            "expiresAt": future
        });
        assert!(switch_guard_reason(&fresh_wb, None, Some(&live)).is_none());

        // 与本机在线账号无关的目标：无本地证据时不误拦。
        let unrelated = json!({
            "uid": "u-demo-2",
            "access_token": "other",
            "refreshedAt": 100,
            "expiresAt": future
        });
        assert!(switch_guard_reason(&unrelated, Some(&ide), Some(&live)).is_none());

        // 已过期的 access_token 一律阻止。
        let expired = json!({
            "uid": "u-demo-3",
            "access_token": "expired",
            "refreshedAt": 999,
            "expiresAt": 1
        });
        let reason = switch_guard_reason(&expired, None, None).expect("过期应阻止");
        assert!(reason.contains("已过期"), "{reason}");
    }

    #[test]
    fn newest_shared_cn_ide_info_only_matches_cn_ide_files() {
        let dir = std::env::temp_dir().join(format!(
            "wb-switch-shared-auth-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("workbuddy-desktop.info"), "{}").unwrap();
        std::fs::write(dir.join("Tencent-Cloud.genie-ide.info"), "{}").unwrap();
        std::fs::write(
            dir.join("Tencent-Cloud.genie-ide-cn@codebuddycn.info"),
            "{}",
        )
        .unwrap();
        let picked = newest_shared_cn_ide_info_in(&dir).unwrap();
        assert_eq!(
            picked.file_name().and_then(|n| n.to_str()),
            Some("Tencent-Cloud.genie-ide-cn@codebuddycn.info")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
