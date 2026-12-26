//! 官方认证文件 `workbuddy-desktop.info` 的路径与读写（四段 JSON）。
//!
//! 对照 server.py `auth_file_path` / `workbuddy_app_path` / `read_auth_file` /
//! `import_from_auth_file`。切换写入（build_account_obj / build_auth_obj /
//! write_account_to_auth_file）在阶段 2 随 switch.rs 落地。

use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

use crate::modules::account::{get_str, secret_value};
use crate::modules::config::{atomic_write, backup_dir, now_ms, utc_iso};
use crate::modules::variant::WbVariant;

/// WorkBuddy 官方认证文件路径（按档位，与 cockpit 一致）。
pub fn auth_file_path(variant: WbVariant) -> PathBuf {
    variant.auth_file_path()
}

/// WorkBuddy 应用路径（按档位）。
pub fn workbuddy_app_path(variant: WbVariant) -> PathBuf {
    #[cfg(target_os = "macos")]
    return crate::modules::process::macos_workbuddy_app_path(variant);

    #[cfg(target_os = "windows")]
    {
        // 探测顺序：运行进程 Path → 缓存 → 注册表 → 环境变量/盘符扫描。
        // 都找不到时返回 LOCALAPPDATA 默认路径，供启动失败文案写出尝试路径。
        if let Some(exe) = crate::modules::process::windows_workbuddy_exe_path(variant) {
            return exe;
        }
        crate::modules::process::windows_default_app_path(variant)
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    return variant.linux_app_path();
}

/// 读取认证文件 JSON；不存在或解析失败返回 None。
pub fn read_auth_file(variant: WbVariant) -> Option<Value> {
    read_auth_file_at(&auth_file_path(variant))
}

/// 读取指定路径的认证文件（单测注入临时登录态文件用）。
pub fn read_auth_file_at(path: &Path) -> Option<Value> {
    if !path.exists() {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// 读取当前生效的 WorkBuddy 登录态：退出标记生效时视为未登录（即使残留旧 .info）。
pub fn live_auth_snapshot_at(path: &Path) -> Option<Value> {
    if logout_marker_active(path) {
        return None;
    }
    read_auth_file_at(path)
}

/// 读取指定档位当前生效的 WorkBuddy 登录态（已考虑 `.logged-out` 标记）。
pub fn live_auth_snapshot(variant: WbVariant) -> Option<Value> {
    live_auth_snapshot_at(&auth_file_path(variant))
}

/// 从官方登录态根对象提取当前账号 uid（`account.uid` 优先）。
pub fn snapshot_account_uid(root: &Value) -> Option<String> {
    root.get("account")
        .and_then(|account| get_str(account, "uid"))
        .or_else(|| get_str(root, "uid"))
        .or_else(|| {
            root.get("account")
                .and_then(|account| get_str(account, "id"))
        })
}

/// 从官方登录态根对象读取 token 字段的原始值（可能是明文，也可能是加密信封）。
pub fn snapshot_token_values(root: &Value) -> Option<(Value, Value)> {
    let auth = root.get("auth")?;
    let access = auth
        .get("accessToken")
        .or_else(|| auth.get("access_token"))
        .or_else(|| root.get("accessToken"))
        .or_else(|| root.get("access_token"))?
        .clone();
    let refresh = auth
        .get("refreshToken")
        .or_else(|| auth.get("refresh_token"))
        .or_else(|| root.get("refreshToken"))
        .or_else(|| root.get("refresh_token"))?
        .clone();
    Some((access, refresh))
}

/// 官方登录态中的最近刷新时间（优先 `auth.lastRefreshTime`，否则 `auth.expiresAt`）。
pub fn snapshot_last_refresh_time(root: &Value) -> Option<i64> {
    let auth = root.get("auth")?;
    parse_ts(auth.get("lastRefreshTime")).or_else(|| parse_ts(auth.get("expiresAt")))
}

/// 可从 `.info` 同步到账号库的明文凭据；加密信封 token 返回 `None`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainAuthTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub token_type: Option<String>,
    pub domain: Option<String>,
    pub expires_at: Option<i64>,
    pub refresh_expires_at: Option<i64>,
    pub last_refresh_time: Option<i64>,
}

fn plain_nonempty_string(v: &Value, key: &str) -> Option<String> {
    match v.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// 解析官方登录态中的明文 token：accessToken 必须是明文字符串；refreshToken
/// 若存在且为加密信封则整体返回 `None`，避免只同步一半凭据造成后续刷新失败。
pub fn plain_tokens_from_auth_snapshot(root: &Value) -> Option<PlainAuthTokens> {
    let auth = root.get("auth")?;
    let access_token = plain_nonempty_string(auth, "accessToken")
        .or_else(|| plain_nonempty_string(auth, "access_token"))
        .or_else(|| plain_nonempty_string(root, "accessToken"))
        .or_else(|| plain_nonempty_string(root, "access_token"))?;
    let refresh_raw = auth
        .get("refreshToken")
        .or_else(|| auth.get("refresh_token"))
        .or_else(|| root.get("refreshToken"))
        .or_else(|| root.get("refresh_token"));
    let refresh_token = match refresh_raw {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    Some(PlainAuthTokens {
        access_token,
        refresh_token,
        token_type: get_str(auth, "tokenType").or_else(|| get_str(auth, "token_type")),
        domain: get_str(auth, "domain").or_else(|| get_str(root, "domain")),
        expires_at: parse_ts(auth.get("expiresAt").or_else(|| root.get("expiresAt"))),
        refresh_expires_at: parse_ts(
            auth.get("refreshExpiresAt")
                .or_else(|| root.get("refreshExpiresAt")),
        ),
        last_refresh_time: parse_ts(auth.get("lastRefreshTime")),
    })
}

/// 把官方登录态的明文凭据应用到账号记录；字段确有变化返回 `true`。
pub fn apply_plain_auth_tokens(account: &mut Value, tokens: &PlainAuthTokens) -> bool {
    let mut changed = false;
    if account.get("access_token").and_then(Value::as_str) != Some(tokens.access_token.as_str()) {
        account["access_token"] = json!(tokens.access_token.clone());
        changed = true;
    }
    if let Some(refresh_token) = &tokens.refresh_token {
        if account.get("refresh_token").and_then(Value::as_str) != Some(refresh_token.as_str()) {
            account["refresh_token"] = json!(refresh_token.clone());
            changed = true;
        }
    }
    if let Some(expires_at) = tokens.expires_at {
        if account.get("expiresAt").and_then(Value::as_i64) != Some(expires_at) {
            account["expiresAt"] = json!(expires_at);
            changed = true;
        }
    }
    if let Some(refresh_expires_at) = tokens.refresh_expires_at {
        if account.get("refreshExpiresAt").and_then(Value::as_i64) != Some(refresh_expires_at) {
            account["refreshExpiresAt"] = json!(refresh_expires_at);
            changed = true;
        }
    }
    if let Some(token_type) = &tokens.token_type {
        if account.get("token_type").and_then(Value::as_str) != Some(token_type.as_str()) {
            account["token_type"] = json!(token_type.clone());
            changed = true;
        }
    }
    if let Some(domain) = &tokens.domain {
        if account.get("domain").and_then(Value::as_str) != Some(domain.as_str()) {
            account["domain"] = json!(domain.clone());
            changed = true;
        }
    }
    if let Some(last_refresh_time) = tokens.last_refresh_time {
        if account.get("refreshedAt").and_then(Value::as_i64) != Some(last_refresh_time) {
            account["refreshedAt"] = json!(last_refresh_time);
            changed = true;
        }
    }
    if changed {
        if let Some(obj) = account.as_object_mut() {
            // 已获得更新凭据，错误标记与原因一并清除（不能依赖 `||` 短路，否则只删掉前者）。
            let _ = obj.remove("needs_relogin");
            let _ = obj.remove("needs_relogin_reason");
        }
    }
    changed
}

/// 切换前备份当前认证文件，返回备份路径。对照 server.py `backup_auth_file`。
pub fn backup_auth_file(variant: WbVariant) -> Option<PathBuf> {
    let path = auth_file_path(variant);
    if !path.exists() {
        return None;
    }
    let dir = backup_dir();
    std::fs::create_dir_all(&dir).ok()?;
    let ts = utc_iso();
    let dest = dir.join(variant.backup_file_name(&ts));
    std::fs::copy(&path, &dest).ok()?;
    Some(dest)
}

/// 从账号库记录构造官方 account 字段。对照 server.py `build_account_obj`。
pub fn build_account_obj(acc: &Value) -> Value {
    let mut obj: Map<String, Value> = match acc.get("profile_raw") {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    };
    obj.insert(
        "uid".to_string(),
        acc.get("uid").cloned().unwrap_or_else(|| json!("")),
    );
    obj.insert(
        "nickname".to_string(),
        acc.get("nickname").cloned().unwrap_or_else(|| json!("")),
    );
    setdefault(&mut obj, "type", json!("personal"));
    setdefault(&mut obj, "accountType", json!(""));
    setdefault(&mut obj, "idp", json!(""));
    setdefault(&mut obj, "oneidAccountId", json!(""));
    setdefault(&mut obj, "areaInfoComplete", json!(false));
    setdefault(&mut obj, "isCurrentOneIdEnterprise", json!(false));
    setdefault(&mut obj, "isCurrentOneIdPersonal", json!(false));
    setdefault(&mut obj, "isFirstLogin", json!(false));
    setdefault(&mut obj, "isCreator", json!(false));
    setdefault(&mut obj, "isAdmin", json!(false));
    setdefault(&mut obj, "uin", json!(""));
    setdefault(&mut obj, "phoneNumber", json!(""));
    setdefault(&mut obj, "lastLogin", json!(true));
    setdefault(&mut obj, "pluginEnabled", json!(true));
    setdefault(
        &mut obj,
        "deployStatus",
        json!({"statusCode": 0, "statusMsg": "", "detailMsg": ""}),
    );
    setdefault(
        &mut obj,
        "sso",
        json!({"domain": "", "domainModifiedTimes": 0}),
    );
    Value::Object(obj)
}

/// 从账号库记录构造官方 auth 字段。对照 server.py `build_auth_obj`。
pub fn build_auth_obj(acc: &Value) -> Value {
    let mut obj: Map<String, Value> = Map::new();
    let raw = acc.get("auth_raw");
    if let Some(Value::Object(m)) = raw {
        let inner = match m.get("auth") {
            Some(Value::Object(im)) => im.clone(),
            _ => m.clone(),
        };
        obj.extend(inner);
    }
    let token_type = acc
        .get("token_type")
        .and_then(|v| v.as_str())
        .unwrap_or("Bearer")
        .to_string();
    let expires_at = acc.get("expiresAt").and_then(|v| v.as_i64());
    let now = now_ms();

    // token 可能是明文字符串或 WorkBuddy 5.6 加密信封：信封必须原样写回，
    // 由 WorkBuddy 读取时自行解密（同一 keyblob）。降级为空串会静默毁掉登录态。
    obj.insert(
        "accessToken".to_string(),
        secret_value(acc, "access_token").unwrap_or_else(|| json!("")),
    );
    obj.insert(
        "refreshToken".to_string(),
        secret_value(acc, "refresh_token").unwrap_or_else(|| json!("")),
    );
    obj.insert("tokenType".to_string(), token_type.into());
    obj.insert(
        "domain".to_string(),
        get_str(acc, "domain").unwrap_or_default().into(),
    );
    obj.insert("lastRefreshTime".to_string(), json!(now));
    setdefault(
        &mut obj,
        "scope",
        json!("openid profile offline_access email"),
    );

    if let Some(expires_at) = expires_at {
        obj.insert("expiresAt".to_string(), json!(expires_at));
        obj.insert(
            "expiresIn".to_string(),
            json!(((expires_at - now) / 1000).max(0)),
        );
        // refreshExpiresAt 优先沿用 auth_raw 中的真实值，缺失时回退账号库顶层字段，
        // 最后才退回 access token 过期时间；不能用 access 过期时间冒充 refresh 过期时间。
        let refresh_exp = obj
            .get("refreshExpiresAt")
            .and_then(|v| v.as_i64())
            .filter(|v| *v > 0)
            .or_else(|| acc.get("refreshExpiresAt").and_then(|v| v.as_i64()))
            .unwrap_or(expires_at);
        obj.insert("refreshExpiresAt".to_string(), json!(refresh_exp));
        obj.insert(
            "refreshExpiresIn".to_string(),
            json!(((refresh_exp - now) / 1000).max(0)),
        );
    } else {
        setdefault(&mut obj, "expiresIn", json!(0));
        setdefault(&mut obj, "refreshExpiresIn", json!(0));
        if let Some(refresh_exp) = acc.get("refreshExpiresAt").and_then(|v| v.as_i64()) {
            setdefault(&mut obj, "refreshExpiresAt", json!(refresh_exp));
        }
    }
    setdefault(&mut obj, "notBeforePolicy", json!(0));
    setdefault(&mut obj, "sessionState", json!(""));
    Value::Object(obj)
}

/// 把账号写入官方认证文件（原子写 + 写后校验）。对照 server.py `write_account_to_auth_file`。
pub fn write_account_to_auth_file(acc: &Value, variant: WbVariant) -> Result<(), String> {
    write_account_to_auth_file_at(acc, &auth_file_path(variant))
}

/// 写入认证文件被拒时的提示：App 管理 / 完全磁盘访问授权入口仅 macOS 存在，
/// 其他平台改为通用排查提示（保留「无权限」前缀，前端据此展示权限告警）。
fn permission_denied_message() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "无权限写入认证文件：请打开 系统设置→隐私与安全性→App 管理，允许本 App 控制 WorkBuddy 的数据（或为其开启『完全磁盘访问』后重试）"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "无权限写入认证文件：请检查文件是否只读或被其他程序占用，并确认当前用户对认证文件及其所在目录有写入权限后重试"
    }
}

/// 选择可原样写回目标 `.info` 的官方快照：只有 uid 匹配且快照不旧于账号库明文凭据时才使用，
/// 以保留 WorkBuddy 自己刷新得到的加密信封，避免切回时用旧明文覆盖成失效登录态。
pub fn restorable_snapshot_for_account(acc: &Value) -> Option<Value> {
    let uid = get_str(acc, "uid")?;
    let snapshot = acc.get("workbuddy_auth").filter(|v| v.is_object())?;
    if snapshot_account_uid(snapshot).as_deref() != Some(uid.as_str()) {
        return None;
    }
    let snapshot_time = snapshot_last_refresh_time(snapshot)?;
    let account_time = parse_ts(acc.get("refreshedAt")).or_else(|| parse_ts(acc.get("createdAt")));
    if account_time.is_some_and(|local| snapshot_time < local) {
        return None;
    }
    snapshot_token_values(snapshot)?;
    Some(snapshot.clone())
}

/// 切号写入 WorkBuddy `.info` 前的准入理由：仅放行 WorkBuddy / IDE 原生登录捕获的快照。
///
/// 实测结论（5.13.2）：OAuth 扫码签出的明文链，即便补齐 `X-Client-*` 与
/// `X-Device-Token` 把 `acr` 抬到 1，切入 WorkBuddy 后仍在首次刷新时被平台拒绝
/// （401 / 12153，`renderer.auth_expired / confirmed_expiry`），并连带吊销服务端会话、
/// 删除 `.info` 与写入 `.logged-out`。因此不再把扫码链写入 WorkBuddy，
/// 只有宿主原生登录并同步进来的可恢复快照允许原样写回。
pub fn native_snapshot_switch_block_reason(acc: &Value) -> Option<String> {
    if restorable_snapshot_for_account(acc).is_some() {
        return None;
    }
    Some(
        "目标账号没有可恢复的 WorkBuddy 原生登录快照，已中止切换：\
         OAuth 扫码凭据切入 WorkBuddy 后会被平台拒绝刷新并吊销整条会话链。\
         请在 WorkBuddy 中原生登录该账号，再点「同步本机」后重试"
            .to_string(),
    )
}

/// 写回官方快照时合并当前 `.info` 与快照里的账号列表，避免切换后其他账号从 allAccounts 丢失。
fn merge_snapshot_all_accounts(snapshot: &Value, existing: &Value, acc: &Value) -> Vec<Value> {
    let mut merged: Vec<Value> = Vec::new();
    fn push_unique(merged: &mut Vec<Value>, item: &Value) {
        let id = item
            .get("uid")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                item.get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            });
        let duplicate = id.is_some_and(|id| {
            merged.iter().any(|existing_item| {
                existing_item
                    .get("uid")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| existing_item.get("id").and_then(Value::as_str))
                    == Some(id)
            })
        });
        if !duplicate {
            merged.push(item.clone());
        }
    }
    if let Some(list) = snapshot
        .get("allAccounts")
        .or_else(|| snapshot.get("accounts"))
        .and_then(Value::as_array)
    {
        for item in list {
            push_unique(&mut merged, item);
        }
    }
    for source in [existing, snapshot] {
        for key in ["allAccounts", "accounts"] {
            if let Some(list) = source.get(key).and_then(Value::as_array) {
                for item in list {
                    push_unique(&mut merged, item);
                }
            }
        }
    }
    let target_uid = get_str(acc, "uid").unwrap_or_default();
    let target_obj = snapshot
        .get("account")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| build_account_obj(acc));
    let mut replaced = false;
    for item in &mut merged {
        let item_uid = item.get("uid").and_then(Value::as_str).unwrap_or("");
        if !target_uid.is_empty() && item_uid == target_uid {
            *item = target_obj.clone();
            replaced = true;
            break;
        }
    }
    if !replaced {
        merged.push(target_obj);
    }
    merged
}

fn write_auth_root_at(path: &Path, session: &Value, expected_access: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let content = serde_json::to_string_pretty(session).map_err(|e| e.to_string())?;
    if let Err(e) = atomic_write(path, &content) {
        eprintln!("[auth] atomic_write FAILED: {e}");
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(permission_denied_message().to_string());
        }
        return Err(e.to_string());
    }

    // 写后校验：按值比较（token 可能是明文字符串，也可能是 WorkBuddy 5.6 加密信封对象）。
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let written_token = written
        .get("auth")
        .and_then(|a| a.get("accessToken"))
        .cloned()
        .unwrap_or(Value::Null);
    if &written_token != expected_access {
        return Err("认证文件写后校验失败，未写入目标账号".to_string());
    }

    // WorkBuddy 优先读取退出标记：即使认证文件已有凭据，标记仍存在时也视为未登录。
    // 必须在写入及校验成功后清理；失败时保留退出状态，并阻止调用方报告切换成功。
    let marker = logout_marker_path(path);
    match std::fs::remove_file(&marker) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "清理 WorkBuddy 退出标记失败（{}）：{error}",
                marker.display()
            ));
        }
    }
    Ok(())
}

fn write_account_to_auth_file_at(acc: &Value, path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let existing = read_auth_file_at(path).unwrap_or_else(|| json!({}));
    if let Some(snapshot) = restorable_snapshot_for_account(acc) {
        let mut session = snapshot;
        let merged = merge_snapshot_all_accounts(&session, &existing, acc);
        session["allAccounts"] = json!(merged);
        session["accounts"] = json!(merged);
        let expected = session
            .get("auth")
            .and_then(|a| a.get("accessToken"))
            .cloned()
            .unwrap_or(Value::Null);
        return write_auth_root_at(path, &session, &expected);
    }
    if let Some(reason) = native_snapshot_switch_block_reason(acc) {
        return Err(reason);
    }
    eprintln!(
        "[auth] write_account: existing is_object={} allAccounts_len={}",
        existing.is_object(),
        existing
            .get("allAccounts")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0)
    );
    let all_accounts = existing
        .get("allAccounts")
        .cloned()
        .or_else(|| existing.get("accounts").cloned())
        .filter(|v| v.is_array())
        .unwrap_or_else(|| json!([]));
    let account_obj = build_account_obj(acc);
    let auth_obj = build_auth_obj(acc);

    // 把目标账号并入 allAccounts（去重：按 uid 或 id）
    let target_uid = get_str(acc, "uid").unwrap_or_default();
    let mut all: Vec<Value> = all_accounts.as_array().cloned().unwrap_or_default();
    all.retain(|a| {
        let primary = a
            .get("uid")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                a.get("id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("");
        primary != target_uid
    });
    all.push(account_obj.clone());
    eprintln!("[auth] write_account: merged allAccounts len={}", all.len());

    let session = json!({
        "account": &account_obj,
        "auth": &auth_obj,
        "accounts": &all,
        "allAccounts": &all,
    });
    let expected_token = auth_obj.get("accessToken").cloned().unwrap_or(Value::Null);
    write_auth_root_at(path, &session, &expected_token)
}

/// 把本 App 刷新得到的新明文 token 写回当前活跃的 `.info`，避免 WorkBuddy 拿着旧
/// refresh token 刷新得到 401 后自行退出登录。
///
/// 写回前校验 uid 与 token 都是本次刷新前的旧值（compare-and-swap）：若期间 WorkBuddy
/// 或另一任务已更新 `.info`，返回 `Ok(false)` 放弃覆盖；退出标记存在时也不写回。
pub fn write_refreshed_tokens_to_auth_file_at(
    account: &Value,
    expected_uid: &str,
    expected_access: &Value,
    expected_refresh: &Value,
    path: &Path,
) -> Result<bool, String> {
    if expected_uid.trim().is_empty() || logout_marker_active(path) {
        return Ok(false);
    }
    let mut root = match read_auth_file_at(path) {
        Some(root) if root.is_object() => root,
        _ => return Ok(false),
    };
    if snapshot_account_uid(&root).as_deref() != Some(expected_uid) {
        return Ok(false);
    }
    let (current_access, current_refresh) = match snapshot_token_values(&root) {
        Some(values) => values,
        None => return Ok(false),
    };
    if &current_access != expected_access || &current_refresh != expected_refresh {
        return Ok(false);
    }
    let Some(new_access) = account
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        return Ok(false);
    };
    let new_refresh = account
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let now = now_ms();
    let Some(auth) = root.get_mut("auth").and_then(Value::as_object_mut) else {
        return Ok(false);
    };
    auth.insert("accessToken".to_string(), json!(new_access));
    if let Some(refresh) = new_refresh {
        auth.insert("refreshToken".to_string(), json!(refresh));
    }
    let token_type = account
        .get("token_type")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Bearer");
    auth.insert("tokenType".to_string(), json!(token_type));
    let last_refresh = account
        .get("refreshedAt")
        .and_then(Value::as_i64)
        .unwrap_or(now);
    auth.insert("lastRefreshTime".to_string(), json!(last_refresh));
    if let Some(domain) = account
        .get("domain")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        auth.entry("domain".to_string())
            .or_insert_with(|| json!(domain));
    }
    if let Some(expires_at) = account.get("expiresAt").and_then(Value::as_i64) {
        auth.insert("expiresAt".to_string(), json!(expires_at));
        auth.insert(
            "expiresIn".to_string(),
            json!(((expires_at - now) / 1000).max(0)),
        );
    }
    if let Some(refresh_expires_at) = account.get("refreshExpiresAt").and_then(Value::as_i64) {
        auth.insert("refreshExpiresAt".to_string(), json!(refresh_expires_at));
        auth.insert(
            "refreshExpiresIn".to_string(),
            json!(((refresh_expires_at - now) / 1000).max(0)),
        );
    }

    let content = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    if let Err(error) = atomic_write(path, &content) {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(permission_denied_message().to_string());
        }
        return Err(error.to_string());
    }
    let written = read_auth_file_at(path).ok_or_else(|| "登录态写后校验失败".to_string())?;
    let written_token = written
        .get("auth")
        .and_then(|a| a.get("accessToken"))
        .cloned()
        .unwrap_or(Value::Null);
    if written_token != json!(new_access) {
        return Err("登录态写后校验失败".to_string());
    }
    Ok(true)
}

/// 官方 `<登录文件>.logged-out` 退出标记是否仍然生效：标记存在且不早于登录文件
/// 修改时间（或登录文件已不存在）才代表当前处于主动退出。用户重新登录写入更新的
/// 登录文件后，残留标记不再屏蔽宿主正在使用的新会话；只判断标记是否存在会把这种
/// 情况误判为未登录。
pub fn logout_marker_active(auth_path: &Path) -> bool {
    let marker = logout_marker_path(auth_path);
    let Ok(marker_meta) = std::fs::metadata(&marker) else {
        return false;
    };
    let Ok(auth_meta) = std::fs::metadata(auth_path) else {
        return true;
    };
    match (marker_meta.modified(), auth_meta.modified()) {
        (Ok(marker_mtime), Ok(auth_mtime)) => marker_mtime >= auth_mtime,
        // 平台无法读取修改时间时保守按生效处理（与旧行为一致）。
        _ => true,
    }
}

/// 官方退出标记是在完整认证文件名后追加后缀，不能替换 `.info` 扩展名。
fn logout_marker_path(auth_path: &Path) -> PathBuf {
    let mut marker = auth_path.as_os_str().to_os_string();
    marker.push(".logged-out");
    PathBuf::from(marker)
}

fn setdefault(map: &mut Map<String, Value>, key: &str, value: Value) {
    if !map.contains_key(key) {
        map.insert(key.to_string(), value);
    }
}

/// 从当前 WorkBuddy 登录态导入账号。对照 server.py `import_from_auth_file`。
pub fn import_from_auth_file(variant: WbVariant) -> Option<Value> {
    imported_account_from_root(read_auth_file(variant)?, variant)
}

fn imported_account_from_root(root: Value, variant: WbVariant) -> Option<Value> {
    let account_obj = root
        .get("account")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let auth_obj = root
        .get("auth")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));

    let uid = get_str(&root, "uid").or_else(|| get_str(&account_obj, "uid"));
    let uid = uid.or_else(|| get_str(&account_obj, "id"));
    // WorkBuddy 5.6 起 nickname/accessToken/refreshToken 可能是 `{$wbEncrypted, envelope}`
    // 加密信封：这里必须原样保留（secret_value），不能 get_str 强转字符串——
    // 否则 accessToken 取不到导致导入恒 400，切换写回时也会把信封覆盖成空串。
    let nickname = secret_value(&root, "nickname")
        .or_else(|| secret_value(&root, "name"))
        .or_else(|| secret_value(&account_obj, "nickname"))
        .or_else(|| secret_value(&account_obj, "label"));
    let email = get_str(&root, "email")
        .or_else(|| get_str(&account_obj, "email"))
        .or_else(|| get_str(&auth_obj, "email"));
    let access_token = secret_value(&auth_obj, "accessToken")
        .or_else(|| secret_value(&auth_obj, "access_token"))
        .or_else(|| secret_value(&root, "accessToken"))
        .or_else(|| secret_value(&root, "access_token"));
    let refresh_token = secret_value(&auth_obj, "refreshToken")
        .or_else(|| secret_value(&auth_obj, "refresh_token"))
        .or_else(|| secret_value(&root, "refreshToken"))
        .or_else(|| secret_value(&root, "refresh_token"));
    let token_type = get_str(&auth_obj, "tokenType")
        .or_else(|| get_str(&auth_obj, "token_type"))
        .unwrap_or_else(|| "Bearer".to_string());
    let domain = get_str(&root, "domain").or_else(|| get_str(&auth_obj, "domain"));
    let expires_at = parse_ts(root.get("expiresAt").or_else(|| auth_obj.get("expiresAt")));
    let refresh_expires_at = parse_ts(
        root.get("refreshExpiresAt")
            .or_else(|| auth_obj.get("refreshExpiresAt")),
    );

    access_token.as_ref()?;

    Some(json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "uid": uid,
        "nickname": nickname,
        "email": email,
        "variant": variant.as_str(),
        "enterpriseName": get_str(&root, "enterpriseName")
            .or_else(|| get_str(&root, "enterprise_name"))
            .or_else(|| get_str(&account_obj, "enterpriseName"))
            .or_else(|| get_str(&account_obj, "enterprise_name")),
        "enterpriseId": get_str(&root, "enterpriseId")
            .or_else(|| get_str(&root, "enterprise_id"))
            .or_else(|| get_str(&account_obj, "enterpriseId"))
            .or_else(|| get_str(&account_obj, "enterprise_id")),
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": token_type,
        "domain": domain,
        "expiresAt": expires_at,
        "refreshExpiresAt": refresh_expires_at,
        "auth_raw": root,
        "profile_raw": account_obj,
        "createdAt": now_ms(),
    }))
}

/// 字符串时间戳转 i64（数字原样保留，不做秒/毫秒换算）。
/// 对照 server.py `import_from_auth_file` 的 str→int 逻辑。
fn parse_ts(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok().map(|f| f as i64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct TempAuthDir(PathBuf);

    impl TempAuthDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "wb-switch-auth-file-{}",
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn auth_path(&self, variant: WbVariant) -> PathBuf {
            self.0.join(auth_file_path(variant).file_name().unwrap())
        }

        fn marker_path(&self, variant: WbVariant) -> PathBuf {
            // 独立指定官方文件名，避免测试与生产实现共享错误的后缀拼接规则。
            self.0.join(match variant {
                WbVariant::Cn => "workbuddy-desktop.info.logged-out",
                WbVariant::Ai => "workbuddy-desktop-ai.info.logged-out",
            })
        }
    }

    impl Drop for TempAuthDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn native_account_for_test(uid: &str, token: Value) -> Value {
        let snapshot = sample_snapshot(uid, token.clone(), json!("test-refresh-token"), 2000);
        json!({
            "uid": uid,
            "access_token": token,
            "refresh_token": "test-refresh-token",
            "refreshedAt": 1000i64,
            "workbuddy_auth": snapshot,
        })
    }

    #[test]
    fn successful_auth_write_clears_only_target_logout_marker() {
        for variant in [WbVariant::Cn, WbVariant::Ai] {
            for token in [
                json!("test-access-token"),
                json!({"$wbEncrypted": 1, "envelope": {"v": 1, "wrapped": "test"}}),
            ] {
                let dir = TempAuthDir::new();
                let path = dir.auth_path(variant);
                let marker = dir.marker_path(variant);
                let other_variant = match variant {
                    WbVariant::Cn => WbVariant::Ai,
                    WbVariant::Ai => WbVariant::Cn,
                };
                let other_path = dir.auth_path(other_variant);
                let other_marker = dir.marker_path(other_variant);
                std::fs::write(&marker, "logged-out").unwrap();
                std::fs::write(&other_marker, "other-logout").unwrap();
                std::fs::write(&other_path, "other-session").unwrap();
                let account = native_account_for_test("target", token.clone());

                write_account_to_auth_file_at(&account, &path).unwrap();

                assert!(
                    !marker.exists(),
                    "WorkBuddy 会忽略带退出标记的认证文件，切换成功必须清理标记"
                );
                let written = read_auth_file_at(&path).unwrap();
                assert_eq!(written["auth"]["accessToken"], token);
                assert_eq!(written["account"]["uid"], "target");
                assert_eq!(
                    std::fs::read_to_string(other_marker).unwrap(),
                    "other-logout"
                );
                assert_eq!(
                    std::fs::read_to_string(other_path).unwrap(),
                    "other-session"
                );
            }
        }
    }

    #[test]
    fn auth_write_without_logout_marker_remains_idempotent() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        let account = native_account_for_test("target", json!("test-access-token"));

        write_account_to_auth_file_at(&account, &path).unwrap();
        write_account_to_auth_file_at(&account, &path).unwrap();

        assert!(!dir.marker_path(WbVariant::Cn).exists());
        let written = read_auth_file_at(&path).unwrap();
        assert_eq!(written["auth"]["accessToken"], "test-access-token");
        let uids: Vec<&str> = written["allAccounts"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item.get("uid").and_then(Value::as_str))
            .collect();
        assert!(uids.contains(&"target"));
        assert_eq!(uids.len(), 2, "原生快照自带账号列表应保留");
    }

    #[test]
    fn permission_denied_message_matches_platform() {
        let message = permission_denied_message();
        assert!(message.starts_with("无权限写入认证文件："));
        #[cfg(target_os = "macos")]
        assert!(message.contains("系统设置") && message.contains("完全磁盘访问"));
        #[cfg(not(target_os = "macos"))]
        assert!(
            !message.contains("系统设置") && !message.contains("完全磁盘访问"),
            "非 macOS 不应引导用户去 macOS 专属授权入口：{message}"
        );
    }

    #[test]
    fn failed_auth_write_preserves_logout_marker() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        let marker = dir.marker_path(WbVariant::Cn);
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("keep"), "existing-data").unwrap();
        std::fs::write(&marker, "logged-out").unwrap();
        let account = json!({"uid": "target", "access_token": "test-access-token"});

        assert!(write_account_to_auth_file_at(&account, &path).is_err());

        assert_eq!(std::fs::read_to_string(marker).unwrap(), "logged-out");
        assert_eq!(
            std::fs::read_to_string(path.join("keep")).unwrap(),
            "existing-data"
        );
    }

    #[test]
    fn failed_logout_marker_removal_is_not_reported_as_success() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        let marker = dir.marker_path(WbVariant::Cn);
        // 用同名非空目录模拟无法 remove_file 的标记，不依赖平台权限行为。
        std::fs::create_dir(&marker).unwrap();
        std::fs::write(marker.join("keep"), "existing-data").unwrap();
        let account = native_account_for_test("target", json!("test-access-token"));

        let error = write_account_to_auth_file_at(&account, &path).unwrap_err();

        assert!(
            error.contains("退出标记"),
            "错误应说明未清理退出标记：{error}"
        );
        assert!(marker.exists());
        assert_eq!(
            read_auth_file_at(&path).unwrap()["account"]["uid"],
            "target"
        );
    }

    #[test]
    fn auth_file_path_is_expected_location() {
        let p = auth_file_path(WbVariant::Cn);
        let s = p.to_string_lossy();
        // 5.13 起可能落在 `<home>/.workbuddy/auth/`，旧版为
        // `CodeBuddyExtension/Data/Public/auth/`；两者都属预期，只校验文件名
        // 与目录形态，具体选路由 variant.rs 的迁移判据测试覆盖。
        assert!(
            s.contains("auth") && s.ends_with("workbuddy-desktop.info"),
            "认证文件路径形态异常: {s}"
        );

        // 国际版：文件名不同，且选路相互独立（数据根 .workbuddy / .workbuddy-ai
        // 各自的迁移标记分开判断），不能沿用旧版「同目录、不同文件」的假设。
        let ai = auth_file_path(WbVariant::Ai);
        let ai_s = ai.to_string_lossy();
        assert!(
            ai_s.contains("auth") && ai_s.ends_with("workbuddy-desktop-ai.info"),
            "国际版认证文件路径形态异常: {ai_s}"
        );
        assert_ne!(p, ai, "两档位路径应相互独立，不应落在同一文件");
    }

    #[test]
    fn backup_file_name_is_distinguishable_per_variant() {
        let ts = "2026-09-15T00-00-00Z";
        assert_eq!(
            WbVariant::Cn.backup_file_name(ts),
            "workbuddy-desktop.2026-09-15T00-00-00Z.info"
        );
        assert_eq!(
            WbVariant::Ai.backup_file_name(ts),
            "workbuddy-desktop-ai.2026-09-15T00-00-00Z.info"
        );
    }

    #[test]
    fn import_from_auth_file_extracts_fields() {
        let root = json!({
            "account": {"uid": "u-1", "nickname": "小明", "email": "a@b.c"},
            "auth": {
                "accessToken": "AT-1",
                "refreshToken": "RT-1",
                "tokenType": "Bearer",
                "domain": "www.codebuddy.cn",
                "expiresAt": "1791912333558",
            },
            "domain": "www.codebuddy.cn",
        });
        // import_from_auth_file 从真实认证文件读取，此处直接测 parse_ts 与字段提取逻辑
        assert_eq!(parse_ts(root["auth"].get("expiresAt")), Some(1791912333558));
        assert_eq!(parse_ts(root["auth"].get("refreshToken")), None);
        assert_eq!(parse_ts(Some(&json!("1786728333"))), Some(1786728333));
    }

    #[test]
    fn import_without_email_does_not_synthesize_one() {
        let account = imported_account_from_root(
            json!({
                "account": {"uid": "u-1", "nickname": "同名用户"},
                "auth": {"accessToken": "test-token"}
            }),
            WbVariant::Cn,
        )
        .expect("auth payload should import");

        assert_eq!(account["uid"], "u-1");
        assert_eq!(account["nickname"], "同名用户");
        assert!(account["email"].is_null());
        assert_eq!(account["variant"], "cn");
    }

    /// 回归：`"accessToken": ""`（含纯空白）的登录态必须判为「没有 token」。
    /// 修复前 `secret_value` 对空串返回 `Some("")`，`imported_account_from_root` 里
    /// `access_token.is_none()` 的检查拦不住，导入会落库一条空凭据账号；
    /// `/api/import-local` 也因此不再返回 400「未读取到本地 WorkBuddy 登录信息」。
    #[test]
    fn blank_access_token_is_not_imported() {
        for blank in ["", "   ", "\t\n"] {
            let imported = imported_account_from_root(
                json!({
                    "account": {"uid": "u-1", "nickname": "小明"},
                    "auth": {"accessToken": blank, "refreshToken": "RT-1"}
                }),
                WbVariant::Cn,
            );
            assert!(imported.is_none(), "空 accessToken（{blank:?}）不得被导入");
        }

        // 加密信封不受影响：仍原样保留，切换写回依赖它。
        let envelope = json!({"$wbEncrypted": 1, "envelope": "enc"});
        let imported = imported_account_from_root(
            json!({
                "account": {"uid": "u-1"},
                "auth": {"accessToken": envelope.clone()}
            }),
            WbVariant::Cn,
        )
        .expect("加密信封 accessToken 必须可导入");
        assert_eq!(imported["access_token"], envelope);
    }

    #[test]
    fn imported_account_records_source_variant() {
        let account = imported_account_from_root(
            json!({
                "account": {"uid": "u-ai"},
                "auth": {"accessToken": "at-ai", "domain": "www.workbuddy.ai"}
            }),
            WbVariant::Ai,
        )
        .expect("auth payload should import");

        assert_eq!(account["variant"], "ai");
        assert_eq!(
            crate::modules::account::variant_of(&account),
            WbVariant::Ai,
            "导入账号自带档位，无需依赖域名兜底"
        );
    }

    fn sample_snapshot(uid: &str, access: Value, refresh: Value, last_refresh: i64) -> Value {
        json!({
            "account": {"uid": uid, "nickname": "User", "email": "u@example.com"},
            "auth": {
                "accessToken": access,
                "refreshToken": refresh,
                "tokenType": "Bearer",
                "domain": "www.codebuddy.cn",
                "lastRefreshTime": last_refresh,
                "expiresAt": last_refresh + 3_600_000,
                "refreshExpiresAt": last_refresh + 7_200_000,
                "scope": "openid profile",
                "sessionState": "sess-1",
            },
            "accounts": [{"uid": "other", "nickname": "Other"}],
            "allAccounts": [
                {"uid": uid, "nickname": "User"},
                {"uid": "other", "nickname": "Other"}
            ],
        })
    }

    #[test]
    fn live_auth_snapshot_respects_logout_marker_and_reads_uid() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        std::fs::write(
            &path,
            serde_json::to_string(&sample_snapshot("u-1", json!("AT-1"), json!("RT-1"), 1000))
                .unwrap(),
        )
        .unwrap();

        let snapshot = live_auth_snapshot_at(&path).expect("无退出标记时应读取到登录态");
        assert_eq!(snapshot_account_uid(&snapshot).as_deref(), Some("u-1"));

        std::fs::write(dir.marker_path(WbVariant::Cn), "logged-out").unwrap();
        assert!(
            live_auth_snapshot_at(&path).is_none(),
            "存在 .logged-out 时即使残留 .info 也视为未登录"
        );

        std::fs::remove_file(dir.marker_path(WbVariant::Cn)).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(live_auth_snapshot_at(&path).is_none());
    }

    #[test]
    fn stale_logout_marker_does_not_mask_relogin() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        let marker = dir.marker_path(WbVariant::Cn);
        std::fs::write(&marker, "logged-out").unwrap();
        // 只有标记没有登录文件：仍视为已退出。
        assert!(logout_marker_active(&path));

        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(
            &path,
            serde_json::to_string(&sample_snapshot("u-1", json!("AT-1"), json!("RT-1"), 1000))
                .unwrap(),
        )
        .unwrap();

        assert!(
            !logout_marker_active(&path),
            "登录文件晚于残留标记时不应视为已退出"
        );
        let snapshot = live_auth_snapshot_at(&path).expect("重新登录后的更新登录文件应生效");
        assert_eq!(snapshot_account_uid(&snapshot).as_deref(), Some("u-1"));
    }

    #[test]
    fn stale_logout_marker_does_not_block_refreshed_token_writeback() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        let marker = dir.marker_path(WbVariant::Cn);
        let now = now_ms();
        let snapshot_text =
            serde_json::to_string(&sample_snapshot("u-1", json!("AT-1"), json!("RT-1"), 1000))
                .unwrap();
        std::fs::write(&path, &snapshot_text).unwrap();
        std::fs::write(&marker, "logged-out").unwrap();
        let account = json!({
            "uid": "u-1",
            "access_token": "AT-2",
            "refresh_token": "RT-2",
            "token_type": "Bearer",
            "expiresAt": now + 3_600_000,
            "refreshExpiresAt": now + 86_400_000,
            "refreshedAt": now,
        });
        // 标记生效时不向已退出登录态写回。
        assert!(!write_refreshed_tokens_to_auth_file_at(
            &account,
            "u-1",
            &json!("AT-1"),
            &json!("RT-1"),
            &path
        )
        .unwrap());

        // 重新登录写入更新的登录文件后，残留标记不再阻止写回。
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(&path, &snapshot_text).unwrap();
        assert!(!logout_marker_active(&path));
        assert!(write_refreshed_tokens_to_auth_file_at(
            &account,
            "u-1",
            &json!("AT-1"),
            &json!("RT-1"),
            &path
        )
        .unwrap());
        assert_eq!(
            read_auth_file_at(&path).unwrap()["auth"]["accessToken"],
            "AT-2"
        );
    }

    #[test]
    fn refreshed_tokens_writeback_preserves_fields_and_uses_cas() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        std::fs::write(
            &path,
            serde_json::to_string(&sample_snapshot("u-1", json!("AT-1"), json!("RT-1"), 1000))
                .unwrap(),
        )
        .unwrap();

        let now = now_ms();
        let account = json!({
            "uid": "u-1",
            "access_token": "AT-2",
            "refresh_token": "RT-2",
            "token_type": "Bearer",
            "expiresAt": now + 3_600_000,
            "refreshExpiresAt": now + 86_400_000,
            "refreshedAt": now,
        });
        let updated = write_refreshed_tokens_to_auth_file_at(
            &account,
            "u-1",
            &json!("AT-1"),
            &json!("RT-1"),
            &path,
        )
        .expect("CAS 命中时应写回成功");
        assert!(updated);

        let root = read_auth_file_at(&path).unwrap();
        assert_eq!(root["auth"]["accessToken"], "AT-2");
        assert_eq!(root["auth"]["refreshToken"], "RT-2");
        assert_eq!(root["auth"]["expiresAt"], now + 3_600_000);
        assert_eq!(root["auth"]["refreshExpiresAt"], now + 86_400_000);
        assert_eq!(root["auth"]["lastRefreshTime"], now);
        assert_eq!(root["auth"]["scope"], "openid profile");
        assert_eq!(root["auth"]["sessionState"], "sess-1");
        assert_eq!(root["account"]["nickname"], "User");
        assert_eq!(root["allAccounts"].as_array().unwrap().len(), 2);

        // 旧期望值（期间已被别处更新）不得覆盖新 token。
        let stale_account = json!({
            "uid": "u-1",
            "access_token": "AT-3",
            "refresh_token": "RT-3",
        });
        assert!(!write_refreshed_tokens_to_auth_file_at(
            &stale_account,
            "u-1",
            &json!("AT-1"),
            &json!("RT-1"),
            &path,
        )
        .unwrap());
        assert_eq!(
            read_auth_file_at(&path).unwrap()["auth"]["accessToken"],
            "AT-2"
        );
        // uid 不匹配也不写回。
        assert!(!write_refreshed_tokens_to_auth_file_at(
            &stale_account,
            "u-2",
            &json!("AT-2"),
            &json!("RT-2"),
            &path,
        )
        .unwrap());
        // 退出标记存在时不向已退出登录态写回。
        std::fs::write(dir.marker_path(WbVariant::Cn), "logged-out").unwrap();
        assert!(!write_refreshed_tokens_to_auth_file_at(
            &stale_account,
            "u-1",
            &json!("AT-2"),
            &json!("RT-2"),
            &path,
        )
        .unwrap());
        assert_eq!(
            read_auth_file_at(&path).unwrap()["auth"]["accessToken"],
            "AT-2"
        );
    }

    #[test]
    fn switch_restores_snapshot_verbatim_preserving_envelopes() {
        let dir = TempAuthDir::new();
        let path = dir.auth_path(WbVariant::Cn);
        let marker = dir.marker_path(WbVariant::Cn);
        std::fs::write(&marker, "logged-out").unwrap();
        // 目标档位当前残留另一账号及其他列表项。
        std::fs::write(
            &path,
            serde_json::to_string(&json!({
                "account": {"uid": "other"},
                "auth": {"accessToken": "other-at", "refreshToken": "other-rt"},
                "allAccounts": [{"uid": "keep", "nickname": "Keep"}],
            }))
            .unwrap(),
        )
        .unwrap();

        let envelope_at = json!({"$wbEncrypted": 1, "envelope": "enc-at"});
        let envelope_rt = json!({"$wbEncrypted": 1, "envelope": "enc-rt"});
        let snapshot = sample_snapshot("u-1", envelope_at.clone(), envelope_rt.clone(), 2000);
        let account = json!({
            "uid": "u-1",
            "access_token": "plain-old",
            "refresh_token": "plain-old-rt",
            "refreshedAt": 1000,
            "profile_raw": {"uid": "u-1", "nickname": "User"},
            "workbuddy_auth": snapshot,
        });

        write_account_to_auth_file_at(&account, &path).unwrap();

        assert!(!marker.exists(), "成功切换后必须清理退出标记");
        let root = read_auth_file_at(&path).unwrap();
        assert_eq!(root["auth"]["accessToken"], envelope_at);
        assert_eq!(root["auth"]["refreshToken"], envelope_rt);
        assert_eq!(root["auth"]["scope"], "openid profile");
        assert_eq!(root["auth"]["sessionState"], "sess-1");
        assert_eq!(root["account"]["uid"], "u-1");
        let uids: Vec<&str> = root["allAccounts"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item.get("uid").and_then(Value::as_str))
            .collect();
        assert!(uids.contains(&"u-1"));
        assert!(uids.contains(&"keep"));
    }

    #[test]
    fn switch_rejects_qr_plaintext_when_snapshot_is_unusable() {
        let cases = [
            // 无原生快照（OAuth 扫码新建）
            None,
            // uid 不匹配
            Some((json!("u-other"), 2000i64, 1000i64)),
            // 快照旧于账号库凭据
            Some((json!("u-1"), 500i64, 1000i64)),
        ];
        for case in cases {
            let dir = TempAuthDir::new();
            let path = dir.auth_path(WbVariant::Cn);
            std::fs::write(
                &path,
                r#"{"account":{"uid":"other"},"auth":{"accessToken":"keep"}}"#,
            )
            .unwrap();
            let snapshot = case.map(|(snapshot_uid, snapshot_time, _)| {
                sample_snapshot(
                    snapshot_uid.as_str().unwrap(),
                    json!("snap-at"),
                    json!("snap-rt"),
                    snapshot_time,
                )
            });
            let account = json!({
                "uid": "u-1",
                "access_token": "plain-at",
                "refresh_token": "plain-rt",
                "refreshedAt": 1000i64,
                "workbuddy_auth": snapshot,
            });
            assert!(native_snapshot_switch_block_reason(&account).is_some());
            assert!(write_account_to_auth_file_at(&account, &path).is_err());
            let root = read_auth_file_at(&path).unwrap();
            assert_eq!(
                root["auth"]["accessToken"], "keep",
                "被拒切换不得改写 .info"
            );
        }
    }

    #[test]
    fn build_auth_obj_falls_back_refresh_expiry_to_account_record() {
        let now = now_ms();
        let acc = json!({
            "access_token": "at",
            "refresh_token": "rt",
            "expiresAt": now + 3_600_000,
            "refreshExpiresAt": now + 30 * 86_400_000,
            // OAuth token 响应只给 refreshExpiresIn，auth_raw 里没有 refreshExpiresAt。
            "auth_raw": {"accessToken": "at", "refreshToken": "rt", "refreshExpiresIn": 2592000},
        });
        let auth = build_auth_obj(&acc);
        assert_eq!(auth["refreshExpiresAt"], now + 30 * 86_400_000);
        assert!(
            (30 * 86_400 - 1..=30 * 86_400).contains(&auth["refreshExpiresIn"].as_i64().unwrap())
        );
        assert!(auth["lastRefreshTime"].as_i64().unwrap() >= now);
        assert!((3598..=3600).contains(&auth["expiresIn"].as_i64().unwrap()));
    }

    #[test]
    fn native_snapshot_switch_block_reason_allows_restorable_snapshot() {
        let snapshot = sample_snapshot("u-1", json!("snap-at"), json!("snap-rt"), 2000);
        let account = json!({
            "uid": "u-1",
            "access_token": "plain-at",
            "refresh_token": "plain-rt",
            "refreshedAt": 1000i64,
            "workbuddy_auth": snapshot,
        });
        assert_eq!(native_snapshot_switch_block_reason(&account), None);
    }
}
