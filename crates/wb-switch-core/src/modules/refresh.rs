//! Token 刷新与保活。
//!
//! 对照 server.py `refresh_account_token` / `ensure_fresh_token` /
//! `run_keepalive_cycle`。

use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use tokio::sync::Mutex as AsyncMutex;

use crate::modules::account::{self, build_auth_headers, get_str, variant_of};
use crate::modules::auth_file;
use crate::modules::config::{
    accounts_file, http_request, load_checkin_config, norm_ts, now_ms, session_only_mode_enabled,
    RunFlagGuard,
};

/// 仅会话关联模式统一提示语：所有被闸门拦下的刷新 / 自动任务共用。
pub const SESSION_ONLY_REFRESH_BLOCKED: &str =
    "已开启仅会话关联模式，Token 刷新已停用；如需恢复请在设置中关闭该模式";

static KEEPALIVE_RUNNING: AtomicBool = AtomicBool::new(false);

const DAY_MS: i64 = 24 * 3600 * 1000;
/// 活跃账号的日常保活至少留出 3 天余量才轮换，避免每天换 token 与 WorkBuddy 抢刷新。
const ACTIVE_KEEPALIVE_LEAD_DAYS: i64 = 3;

static ACCOUNT_REFRESH_LOCKS: OnceLock<std::sync::Mutex<HashMap<String, Arc<AsyncMutex<()>>>>> =
    OnceLock::new();

fn account_refresh_key(account: &Value) -> String {
    let identity = get_str(account, "uid")
        .or_else(|| get_str(account, "id"))
        .or_else(|| get_str(account, "email"))
        .unwrap_or_default();
    format!("{}:{identity}", variant_of(account).as_str())
}

/// 同一账号的刷新必须串行：refresh token 一次性轮换，两个并发刷新会让后一个拿旧 token 失败。
fn account_refresh_lock(account: &Value) -> Arc<AsyncMutex<()>> {
    let locks = ACCOUNT_REFRESH_LOCKS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut map = locks.lock().unwrap();
    map.entry(account_refresh_key(account))
        .or_insert_with(|| Arc::new(AsyncMutex::new(())))
        .clone()
}

/// 重新从磁盘读取账号最新记录，避免用调用方手里的旧快照覆盖刚写入的新 token / 快照字段。
fn latest_account_record_in(accounts_path: &Path, account: &Value) -> Value {
    let id = get_str(account, "id");
    let uid = get_str(account, "uid");
    account::load_accounts_at(accounts_path)
        .into_iter()
        .find(|existing| {
            id.as_ref()
                .is_some_and(|id| get_str(existing, "id").as_deref() == Some(id.as_str()))
                || uid
                    .as_ref()
                    .is_some_and(|uid| get_str(existing, "uid").as_deref() == Some(uid.as_str()))
        })
        .unwrap_or_else(|| account.clone())
}

fn save_account_record(accounts_path: &Path, account: &Value) -> Value {
    account::upsert_account_at(accounts_path, account).unwrap_or_else(|error| {
        eprintln!("[refresh] 保存账号记录失败：{error}");
        account.clone()
    })
}

fn mark_relogin_at(accounts_path: &Path, mut account: Value, reason: String) -> Value {
    account["needs_relogin"] = json!(true);
    account["needs_relogin_reason"] = json!(reason);
    save_account_record(accounts_path, &account)
}

fn snapshot_matches_account_uid(account: &Value, snapshot: &Value) -> bool {
    match (
        get_str(account, "uid"),
        auth_file::snapshot_account_uid(snapshot),
    ) {
        (Some(uid), Some(snapshot_uid)) => uid == snapshot_uid,
        _ => false,
    }
}

/// 活跃 `.info` 的刷新时间不早于账号库记录时才采用其中的明文凭据，避免旧快照覆盖
/// 刚通过 OAuth 登录得到的凭据；两侧都缺时间时用 `expiresAt` 判断新旧。
fn snapshot_tokens_newer_than_account(
    snapshot: &Value,
    account: &Value,
    tokens: &auth_file::PlainAuthTokens,
) -> bool {
    if let Some(snapshot_time) = auth_file::snapshot_last_refresh_time(snapshot) {
        let account_time = account
            .get("refreshedAt")
            .and_then(Value::as_i64)
            .or_else(|| account.get("createdAt").and_then(Value::as_i64));
        return account_time.is_none_or(|local| snapshot_time >= local);
    }
    match (
        tokens.expires_at,
        account.get("expiresAt").and_then(Value::as_i64),
    ) {
        (Some(snapshot_exp), Some(account_exp)) => snapshot_exp > account_exp,
        _ => true,
    }
}

/// 用当前活跃 `.info` 里的明文凭据更新账号记录；uid 不匹配、信封凭据、旧快照或
/// 字段未变时返回 false。
fn sync_account_from_auth_snapshot(account: &mut Value, snapshot: &Value) -> bool {
    if !snapshot_matches_account_uid(account, snapshot) {
        return false;
    }
    let Some(tokens) = auth_file::plain_tokens_from_auth_snapshot(snapshot) else {
        return false;
    };
    if !snapshot_tokens_newer_than_account(snapshot, account, &tokens) {
        return false;
    }
    auth_file::apply_plain_auth_tokens(account, &tokens)
}

fn adopt_live_plain_tokens_at(account: &mut Value, accounts_path: &Path, auth_path: &Path) -> bool {
    let Some(snapshot) = auth_file::live_auth_snapshot_at(auth_path) else {
        return false;
    };
    if !sync_account_from_auth_snapshot(account, &snapshot) {
        return false;
    }
    *account = save_account_record(accounts_path, account);
    true
}

fn adopt_live_plain_tokens_at_paths(
    account: &Value,
    accounts_path: &Path,
    auth_path: &Path,
) -> Value {
    let mut latest = latest_account_record_in(accounts_path, account);
    adopt_live_plain_tokens_at(&mut latest, accounts_path, auth_path);
    latest
}

/// 401 重试前同步最新凭据：复用账号库里其它任务刚刷新的结果，其次吸收活跃 `.info`
/// 中同 uid 的较新明文凭据。返回最新账号记录（必要时已落盘）。
pub fn adopt_live_plain_tokens(account: &Value) -> Value {
    let accounts_path = accounts_file();
    let auth_path = auth_file::auth_file_path(variant_of(account));
    adopt_live_plain_tokens_at_paths(account, &accounts_path, &auth_path)
}

/// 两个账号记录的 access/refresh token 是否不同（401 后据此判断是否需要直接重试）。
pub fn auth_tokens_differ(left: &Value, right: &Value) -> bool {
    left.get("access_token") != right.get("access_token")
        || left.get("refresh_token") != right.get("refresh_token")
}

/// 刷新成功后可写回的活跃 `.info` 目标：同 uid 且 `.info` 中是明文凭据时，记下写回前
/// 的原始 token 值作为 compare-and-swap 期望值；加密信封属于 WorkBuddy 自己刷新出的
/// 登录态，本应用不覆盖。
fn live_plain_writeback_target(
    account: &Value,
    auth_path: &Path,
) -> Option<(String, Value, Value)> {
    let uid = get_str(account, "uid")?;
    let snapshot = auth_file::live_auth_snapshot_at(auth_path)?;
    if auth_file::snapshot_account_uid(&snapshot).as_deref() != Some(uid.as_str()) {
        return None;
    }
    // accessToken 必须是明文字符串，refreshToken 若存在也必须是明文。
    auth_file::plain_tokens_from_auth_snapshot(&snapshot)?;
    let (access, refresh) = auth_file::snapshot_token_values(&snapshot)?;
    Some((uid, access, refresh))
}

fn live_auth_is_encrypted_for_account(account: &Value, auth_path: &Path) -> bool {
    let Some(snapshot) = auth_file::live_auth_snapshot_at(auth_path) else {
        return false;
    };
    snapshot_matches_account_uid(account, &snapshot)
        && auth_file::plain_tokens_from_auth_snapshot(&snapshot).is_none()
}

/// 刷新未成功后尝试吸收期间被其它任务/WorkBuddy 更新的凭据；有更新才重试一次。
fn adopt_after_failed_refresh(
    account: &mut Value,
    accounts_path: &Path,
    auth_path: &Path,
    used_access: &Value,
    used_refresh: &Value,
) -> bool {
    let disk = latest_account_record_in(accounts_path, account);
    let disk_changed = disk.get("access_token") != Some(used_access)
        || disk.get("refresh_token") != Some(used_refresh);
    if disk_changed
        && disk
            .get("refresh_token")
            .and_then(Value::as_str)
            .is_some_and(|token| !token.trim().is_empty())
    {
        *account = disk;
        adopt_live_plain_tokens_at(account, accounts_path, auth_path);
        return true;
    }
    adopt_live_plain_tokens_at(account, accounts_path, auth_path)
}

/// 调用方手里的 token 已经被磁盘账号库或活跃 `.info` 更新时，直接复用最新凭据，不再刷新。
fn caller_tokens_superseded(requested: &Value, current: &Value) -> bool {
    let caller_at = requested
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("");
    let caller_rt = requested
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or("");
    let current_at = current
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("");
    let current_rt = current
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or("");
    !current_at.is_empty() && (current_at != caller_at || current_rt != caller_rt)
}

fn lazy_refresh_due(account: &Value, lazy_hours: i64, now: i64) -> bool {
    let exp = account.get("expiresAt").and_then(Value::as_i64);
    match exp {
        Some(e) => now >= e || e - now < lazy_hours * 3600 * 1000,
        None => true,
    }
}

/// 保活是否应刷新该账号。
///
/// 普通账号沿用原有语义（`keep_days <= 0` 每天刷新）；WorkBuddy 当前活跃账号改为
/// 仅在临近过期（至少提前 3 天，或按配置更大余量）才轮换，刷新后再通过写回 `.info`
/// 同步给 WorkBuddy，避免每天在它背后换掉 refresh token。
fn keepalive_should_refresh(
    expires_at: Option<i64>,
    refresh_expires_at: Option<i64>,
    keep_days: i64,
    active: bool,
    now: i64,
) -> bool {
    if active {
        let lead = keep_days.max(ACTIVE_KEEPALIVE_LEAD_DAYS) * DAY_MS;
        let mut deadlines = [expires_at, refresh_expires_at].into_iter().flatten();
        match deadlines.next() {
            None => true,
            Some(first) => {
                let nearest = deadlines.fold(first, i64::min);
                now >= nearest || nearest - now < lead
            }
        }
    } else if keep_days <= 0 {
        true
    } else {
        match expires_at {
            Some(e) => now >= e || e - now < keep_days * DAY_MS,
            None => true,
        }
    }
}

/// 刷新接口 URL：基址按凭据签发域解析（`account::api_base`），路径前缀按账号档位选。
///
/// 旧账号（无签发域可解析）回落档位默认端点，与原行为逐字一致；新链 CN token 签发域
/// 为 workbuddy.cn 时不会再被发往 codebuddy.cn 触发跨域 401。
fn refresh_url(account: &Value) -> String {
    let variant = crate::modules::account::variant_of(account);
    format!(
        "{}{}/auth/token/refresh",
        account::api_base(account),
        variant.api_prefix()
    )
}

/// 构造刷新请求头：鉴权头 + 刷新会话头。
///
/// `X-Auth-Refresh-Source: plugin` 必须保留：两个档位的官方客户端刷新时都发送该头，
/// 缺失时网关会把这次刷新判定成另一个 client 来源，国际版实测返回
/// `invalid_grant: Invalid refresh token`（code 12153）。抽成纯函数是为了让单测
/// 能把这个头固定住，避免将来被顺手删掉。
fn refresh_headers(account: &Value, refresh_token: &str) -> HashMap<String, String> {
    let mut headers = build_auth_headers(account);
    headers.insert("X-Refresh-Token".to_string(), refresh_token.to_string());
    headers.insert("X-Auth-Refresh-Source".to_string(), "plugin".to_string());
    headers
}

/// 刷新核心：可注入账号库路径、登录态路径与 HTTP 抓取函数（单测用）。
async fn refresh_account_token_at<F, Fut>(
    requested: Value,
    accounts_path: &Path,
    auth_path: &Path,
    fetch: F,
) -> Value
where
    F: Fn(String, HashMap<String, String>) -> Fut,
    Fut: Future<Output = Value>,
{
    // 同一账号的刷新必须串行：refresh token 一次性轮换，并发刷新会让后一个拿旧 token 失败。
    // 拿到锁后重新读盘，避免用等待期间已过期的调用方快照覆盖刚写入的新 token。
    let lock = account_refresh_lock(&requested);
    let _guard = lock.lock().await;

    let mut account = latest_account_record_in(accounts_path, &requested);
    adopt_live_plain_tokens_at(&mut account, accounts_path, auth_path);

    // 等待锁期间别的任务已完成刷新（或 WorkBuddy 已把新明文写进 `.info`）：
    // 直接复用最新凭据，不再做第二次轮换。
    if caller_tokens_superseded(&requested, &account) {
        return account;
    }

    let mut retried_after_credential_update = false;
    loop {
        let Some(rt) = account
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .map(str::to_string)
        else {
            return mark_relogin_at(
                accounts_path,
                account,
                "缺少 refresh token，无法刷新，需重新登录".to_string(),
            );
        };

        let previous_access_token = account
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::to_string);
        let used_access = account.get("access_token").cloned().unwrap_or(Value::Null);
        let used_refresh = json!(rt);
        // 写回 CAS 期望值必须在发出刷新请求前、对应当前 `.info` 内容取好。
        let writeback_target = live_plain_writeback_target(&account, auth_path);

        let headers = refresh_headers(&account, &rt);
        // 刷新必须走账号自身档位的域名：把国际版 token 打到国内网关等于登录失效。
        let url = refresh_url(&account);
        let resp = fetch(url, headers).await;
        let code = resp.get("code").and_then(Value::as_i64).unwrap_or(-1);
        if code != 0 && code != 200 {
            // 期间 WorkBuddy/其它任务可能已经轮换出更新的凭据：吸收后重试一次，
            // 而不是直接标 needs_relogin 或覆盖活跃登录态。
            if !retried_after_credential_update
                && adopt_after_failed_refresh(
                    &mut account,
                    accounts_path,
                    auth_path,
                    &used_access,
                    &used_refresh,
                )
            {
                retried_after_credential_update = true;
                continue;
            }
            let message = resp
                .get("message")
                .or_else(|| resp.get("msg"))
                .and_then(Value::as_str)
                .unwrap_or("未知错误");
            let mut reason = format!("刷新失败(code={code}): {message}");
            if live_auth_is_encrypted_for_account(&account, auth_path) {
                // WorkBuddy 自己刷新出的加密凭据无法在本应用解密，也绝不能覆盖：
                // 只标本应用侧 needs_relogin，活跃登录态保持原样。
                reason.push_str(
                    "（WorkBuddy 活跃登录态为加密凭据，本应用未覆盖，请重新登录或切号同步）",
                );
            }
            return mark_relogin_at(accounts_path, account, reason);
        }

        let data = resp.get("data").cloned().unwrap_or_else(|| json!({}));
        let new_at = data
            .get("accessToken")
            .and_then(Value::as_str)
            .or_else(|| data.get("access_token").and_then(Value::as_str))
            .map(str::to_string);
        let Some(new_at) = new_at else {
            return mark_relogin_at(
                accounts_path,
                account,
                "刷新响应缺少 accessToken".to_string(),
            );
        };

        account["access_token"] = json!(new_at);
        if let Some(new_rt) = data
            .get("refreshToken")
            .and_then(Value::as_str)
            .or_else(|| data.get("refresh_token").and_then(Value::as_str))
        {
            account["refresh_token"] = json!(new_rt);
        }
        // 官方接口只返回相对 expiresIn（秒），需换算为绝对时间戳
        let new_exp = norm_ts(data.get("expiresAt").or_else(|| data.get("expires_at")));
        let new_exp = match new_exp {
            Some(v) => Some(v),
            None => data
                .get("expiresIn")
                .and_then(Value::as_i64)
                .map(|e| now_ms() + e * 1000),
        };
        if let Some(v) = new_exp {
            account["expiresAt"] = json!(v);
        }
        let fallback_rt_exp = norm_ts(
            account
                .get("auth_raw")
                .and_then(|a| a.get("refreshExpiresAt")),
        );
        let mut new_rt_exp = norm_ts(
            data.get("refreshExpiresAt")
                .or_else(|| data.get("refresh_expires_at")),
        );
        if new_rt_exp.is_none() {
            new_rt_exp = fallback_rt_exp;
        }
        let new_rt_exp = match new_rt_exp {
            Some(v) => Some(v),
            None => data
                .get("refreshExpiresIn")
                .and_then(|v| v.as_i64())
                .map(|e| now_ms() + e * 1000),
        };
        if let Some(v) = new_rt_exp {
            account["refreshExpiresAt"] = json!(v);
        }
        account["refreshedAt"] = json!(now_ms());
        let map = account.as_object_mut().unwrap();
        map.remove("needs_relogin");
        map.remove("needs_relogin_reason");
        let saved = save_account_record(accounts_path, &account);

        // 本应用是同一 refresh token 链的唯一刷新方：刷新成功后必须把新 token 写回
        // 当前活跃 `.info`，否则 WorkBuddy 会拿着已失效的旧 refresh token 刷新后退出登录。
        if let Some((uid, expected_access, expected_refresh)) = writeback_target {
            match auth_file::write_refreshed_tokens_to_auth_file_at(
                &saved,
                &uid,
                &expected_access,
                &expected_refresh,
                auth_path,
            ) {
                Ok(true) => {}
                Ok(false) => eprintln!(
                    "[refresh] 活跃 WorkBuddy 登录态在刷新期间已变化，放弃写回新 token（uid={uid}）"
                ),
                Err(error) => {
                    eprintln!("[refresh] 写回活跃 WorkBuddy 登录态失败（uid={uid}）：{error}")
                }
            }
        }

        // Windows 不执行 apiKeyHelper；当前 CLI 账号刷新后同步 settings env。
        // 同步失败不阻断 WorkBuddy 保活；状态接口会根据 settings 与账号库是否
        // 一致显示“待同步”，避免把认证配置错误混入账号数据。
        if cfg!(windows) && accounts_path == accounts_file() {
            let _ = crate::modules::codebuddy_cli::sync_windows_env_for_account(
                &saved,
                previous_access_token.as_deref(),
            );
        }
        return saved;
    }
}

/// 刷新单账号 token（POST /v2/plugin/auth/token/refresh），成功则落盘并返回新账号。
///
/// 刷新失败（refresh token 失效等）时给账号标记 needs_relogin，避免无限重试。
pub async fn refresh_account_token(account: Value) -> Value {
    // 仅会话关联模式：统一闸门。不发刷新请求、不改账号库、不写活跃 `.info`，
    // 任何遗漏的上层调用最多原样返回，绝不会消费一次性 refresh token。
    if session_only_mode_enabled() {
        return account;
    }
    let accounts_path = accounts_file();
    let auth_path = auth_file::auth_file_path(variant_of(&account));
    refresh_account_token_at(account, &accounts_path, &auth_path, |url, headers| async move {
        http_request(&url, "POST", Some(json!({})), Some(&headers)).await
    })
    .await
}

/// 惰性刷新：expiresAt 缺失或剩余 < lazy_refresh_hours 则刷新。返回最新账号。
pub async fn ensure_fresh_token(account: Value, cfg: &Value) -> Value {
    let lazy_h = cfg
        .get("lazy_refresh_hours")
        .and_then(|v| v.as_i64())
        .unwrap_or(24);
    // 先同步账号库 / 活跃 `.info` 中可能更新的明文凭据，再判断是否临近过期。
    let mut account = adopt_live_plain_tokens(&account);
    if session_only_mode_enabled() {
        // 仅会话关联模式：只做本地明文同步，不触发刷新。
        return account;
    }
    let has_rt = !account
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .is_empty();
    if has_rt && lazy_refresh_due(&account, lazy_h, now_ms()) {
        account = refresh_account_token(account).await;
    }
    account
}

/// 账号是否是当前 WorkBuddy 活跃登录态（同档位 `.info` 同 uid，且无退出标记）。
fn is_active_workbuddy_account(account: &Value) -> bool {
    let Some(uid) = get_str(account, "uid") else {
        return false;
    };
    let Some(snapshot) = auth_file::live_auth_snapshot(variant_of(account)) else {
        return false;
    };
    auth_file::snapshot_account_uid(&snapshot).as_deref() == Some(uid.as_str())
}

/// 非切换链路（积分 / 签到等明文 API 请求）在发请求前的凭据可用性拦截。
///
/// 返回 `Some(reason)` 时调用方应直接展示可读提示，不再用账号库旧明文 token
/// 发请求或触发刷新：既避免网关 401 HTML 回显（issue #94），也避免在刷新轮换
/// 共享链后无法写回加密 `.info`、导致 WorkBuddy 下一次刷新被吊销。
pub fn plaintext_credential_block_reason(account: &Value) -> Option<String> {
    plaintext_credential_block_reason_at(account, &auth_file::auth_file_path(variant_of(account)))
}

/// 账号库明文凭据的刷新时间（毫秒），用于与加密快照的 `lastRefreshTime` 比较。
fn account_plain_refresh_time(account: &Value) -> Option<i64> {
    let parse = |key: &str| -> Option<i64> {
        let value = account.get(key)?;
        value
            .as_i64()
            .or_else(|| value.as_f64().map(|f| f as i64))
            .or_else(|| value.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    };
    parse("refreshedAt").or_else(|| parse("createdAt"))
}

/// 加密快照是否明确晚于账号库明文链的刷新时间。
///
/// 严格晚于时，快照可能来自原生登录或 WorkBuddy 自行轮换，账号库明文链大概率已被
/// 取代 / 吊销，不能用它请求接口；时间相等说明快照就是本账号明文链被 WorkBuddy
/// 重新加密后的同一形态（如切换写入后 WorkBuddy 将 `.info` 加密），明文链仍可用。
/// 缺少任一可比较时间时按“快照更新”保守处理，维持原有的加密凭据拦截。
fn snapshot_is_newer_than_plain_chain(snapshot: &Value, account: &Value) -> bool {
    match (
        auth_file::snapshot_last_refresh_time(snapshot),
        account_plain_refresh_time(account),
    ) {
        (Some(snapshot_time), Some(plain_time)) => snapshot_time > plain_time,
        _ => true,
    }
}

fn plaintext_credential_block_reason_at(account: &Value, auth_path: &Path) -> Option<String> {
    if let Some(error) = crate::modules::account::envelope_token_error(account) {
        return Some(error);
    }
    if let Some(uid) = get_str(account, "uid") {
        if let Some(snapshot) = auth_file::live_auth_snapshot_at(auth_path) {
            let same_uid = auth_file::snapshot_account_uid(&snapshot).as_deref() == Some(&uid);
            if same_uid
                && auth_file::plain_tokens_from_auth_snapshot(&snapshot).is_none()
                && snapshot_is_newer_than_plain_chain(&snapshot, account)
            {
                return Some(
                    "当前 WorkBuddy 为原生登录态（加密凭据），本应用无法读取其积分 / 签到；\
                     如需积分或在切换器中管理，请重新扫码获取明文凭据"
                        .to_string(),
                );
            }
        }
    }
    if let Some(snapshot) = auth_file::restorable_snapshot_for_account(account) {
        if auth_file::plain_tokens_from_auth_snapshot(&snapshot).is_none()
            && snapshot_is_newer_than_plain_chain(&snapshot, account)
        {
            return Some(
                "该账号当前为 WorkBuddy 原生登录态（加密凭据快照），本应用无法读取其积分 / 签到；\
                 如需积分，请在切换器中重新扫码获取明文凭据"
                    .to_string(),
            );
        }
    }
    if account.get("needs_relogin").and_then(Value::as_bool) == Some(true) {
        return Some("该账号凭据已失效，需重新登录后再查询积分或签到".to_string());
    }
    None
}

/// 保活检查：每天由后台循环调用一次。普通账号默认（keepalive_days <= 0）无条件刷新
/// 全部带 refresh token 的账号；当前活跃账号仅在临近过期时轮换并写回 `.info`。
///
/// 高频保活是为了避免官方服务端清理闲置的 refresh 会话——曾出现闲置数天后
/// 刷新返回 12153 invalid_grant（Session doesn't have required client）导致
/// 账号被迫重新登录。
pub async fn run_keepalive_cycle() -> Value {
    let Some(_guard) = RunFlagGuard::try_acquire(&KEEPALIVE_RUNNING) else {
        return json!({"skipped": "already_running"});
    };
    if session_only_mode_enabled() {
        return json!({"skipped": "session_only", "checked": 0, "refreshed": []});
    }
    let cfg = load_checkin_config();
    let keep_days = cfg
        .get("keepalive_days")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    // 先捕获活跃 `.info` 快照：原生加密登录态进入账号库，并清除过期的重登标记。
    crate::modules::account::capture_live_workbuddy_snapshots();
    let accounts = crate::modules::account::load_accounts();
    let total = accounts.len();
    let now = now_ms();
    let mut results: Vec<Value> = Vec::new();
    for acc in accounts {
        let acc = adopt_live_plain_tokens(&acc);
        let active = is_active_workbuddy_account(&acc);
        if let Some(reason) = plaintext_credential_block_reason(&acc) {
            results.push(json!({
                "email": crate::modules::account::account_display_name(&acc),
                "status": "skipped",
                "reason": reason,
            }));
            continue;
        }
        let expires_at = acc.get("expiresAt").and_then(|v| v.as_i64());
        let refresh_expires_at = acc.get("refreshExpiresAt").and_then(|v| v.as_i64());
        if !keepalive_should_refresh(expires_at, refresh_expires_at, keep_days, active, now) {
            continue;
        }
        if acc
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .is_empty()
        {
            let acc = mark_relogin_at(
                &accounts_file(),
                acc,
                "缺少 refresh token，无法保活，需重新登录".to_string(),
            );
            results.push(json!({
                "email": crate::modules::account::account_display_name(&acc),
                "status": "missing_rt",
            }));
            continue;
        }
        let fresh = refresh_account_token(acc).await;
        let failed = fresh.get("needs_relogin").and_then(|v| v.as_bool()) == Some(true);
        results.push(json!({
            "email": crate::modules::account::account_display_name(&fresh),
            "status": if failed { "failed" } else { "ok" },
            "error": if failed {
                fresh.get("needs_relogin_reason").and_then(|v| v.as_str()).map(|s| s.to_string())
            } else {
                None
            },
        }));
    }
    json!({"checked": total, "refreshed": results})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_url_follows_account_variant() {
        // 旧账号（无档位字段）→ 国内版，与改造前逐字一致。
        assert_eq!(
            refresh_url(&json!({"uid": "u-1"})),
            format!(
                "{}/v2/plugin/auth/token/refresh",
                crate::modules::variant::WbVariant::Cn.api_endpoint()
            )
        );
        assert_eq!(
            refresh_url(&json!({"uid": "u-1", "access_token": "t"})),
            "https://www.codebuddy.cn/v2/plugin/auth/token/refresh"
        );
        // 国际版账号 → 国际版域名。
        assert_eq!(
            refresh_url(&json!({"uid": "u-2", "variant": "ai"})),
            format!(
                "{}/v2/plugin/auth/token/refresh",
                crate::modules::variant::WbVariant::Ai.api_endpoint()
            )
        );
        assert_ne!(
            refresh_url(&json!({"variant": "ai"})),
            refresh_url(&json!({"variant": "cn"}))
        );
    }

    /// 签发域优先：国内版新链（iss=workbuddy.cn）刷新不能被发往 codebuddy.cn。
    #[test]
    fn refresh_url_follows_token_issuer_domain() {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let jwt = |iss: &str| {
            format!(
                "{}.{}.sig",
                engine.encode("{}"),
                engine.encode(json!({"iss": iss}).to_string())
            )
        };
        assert_eq!(
            refresh_url(&json!({
                "uid": "u-1",
                "variant": "cn",
                "domain": "www.codebuddy.cn",
                "access_token": jwt("https://www.workbuddy.cn/auth/realms/copilot"),
            })),
            "https://www.workbuddy.cn/v2/plugin/auth/token/refresh"
        );
        assert_eq!(
            refresh_url(&json!({
                "uid": "u-2",
                "variant": "cn",
                "domain": "www.workbuddy.cn",
                "access_token": jwt("https://www.codebuddy.cn/auth/realms/copilot"),
            })),
            "https://www.codebuddy.cn/v2/plugin/auth/token/refresh"
        );
        // 非官方 issuer 不参与映射，回落账号 domain 的官方根域。
        assert_eq!(
            refresh_url(&json!({
                "uid": "u-3",
                "variant": "cn",
                "domain": "www.workbuddy.cn",
                "access_token": jwt("https://copilot.tencent.com/auth/realms/copilot"),
            })),
            "https://www.workbuddy.cn/v2/plugin/auth/token/refresh"
        );
    }

    /// AC11：刷新请求头必须带 `X-Auth-Refresh-Source: plugin`，两个档位都覆盖。
    ///
    /// 断言为 `Some("plugin")`：头被删掉时为 `None`，用例立即失败，不会被写成恒真。
    #[test]
    fn refresh_headers_always_declare_plugin_refresh_source() {
        let cases = [
            // 国内版：旧账号（无档位字段）与显式档位各一例。
            json!({"uid": "u-cn", "access_token": "at", "refresh_token": "rt"}),
            json!({"uid": "u-cn", "access_token": "at", "variant": "cn"}),
            // 国际版：D1 的失败现场。
            json!({"uid": "u-ai", "access_token": "at", "variant": "ai"}),
        ];
        for account in cases {
            let headers = refresh_headers(&account, "rt-value");
            assert_eq!(
                headers.get("X-Auth-Refresh-Source").map(String::as_str),
                Some("plugin"),
                "刷新请求头缺少 X-Auth-Refresh-Source: plugin（{account}）"
            );
            // 刷新会话头不能被这次改动挤掉。
            assert_eq!(
                headers.get("X-Refresh-Token").map(String::as_str),
                Some("rt-value")
            );
            // 刷新不带 platform 查询参数/头：官方刷新同样不带（research §2 已推翻旧假设）。
            assert!(!headers.contains_key("platform"));
        }
    }

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn auth_snapshot(uid: &str, access: Value, refresh: Value, last_refresh: i64) -> Value {
        json!({
            "account": {"uid": uid, "nickname": "User"},
            "auth": {
                "accessToken": access,
                "refreshToken": refresh,
                "tokenType": "Bearer",
                "domain": "www.codebuddy.cn",
                "lastRefreshTime": last_refresh,
                "expiresAt": last_refresh + 3_600_000,
                "refreshExpiresAt": last_refresh + 86_400_000,
                "scope": "openid profile",
                "sessionState": "sess-1",
            },
            "allAccounts": [{"uid": uid, "nickname": "User"}],
        })
    }

    fn refresh_success(access: &str, refresh: &str) -> Value {
        json!({
            "code": 0,
            "data": {
                "accessToken": access,
                "refreshToken": refresh,
                "expiresIn": 3600,
                "refreshExpiresIn": 86400,
            }
        })
    }

    struct TempRefreshEnv {
        root: PathBuf,
        accounts: PathBuf,
        auth: PathBuf,
    }

    impl TempRefreshEnv {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "wb-switch-refresh-{}",
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&root).unwrap();
            let accounts = root.join("accounts.json");
            let auth = root.join("workbuddy-desktop.info");
            Self {
                root,
                accounts,
                auth,
            }
        }

        fn write_account(&self, account: &Value) {
            std::fs::write(
                &self.accounts,
                serde_json::to_string(&json!([account])).unwrap(),
            )
            .unwrap();
        }

        fn write_auth(&self, snapshot: &Value) {
            std::fs::write(&self.auth, serde_json::to_string(snapshot).unwrap()).unwrap();
        }

        fn read_account(&self) -> Value {
            account::load_accounts_at(&self.accounts)
                .into_iter()
                .next()
                .expect("账号记录应存在")
        }

        fn read_auth(&self) -> Value {
            auth_file::read_auth_file_at(&self.auth).expect("登录态应存在")
        }
    }

    impl Drop for TempRefreshEnv {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn active_plain_account(now: i64) -> Value {
        json!({
            "id": "acc-1",
            "uid": "u-1",
            "variant": "cn",
            "access_token": "AT-1",
            "refresh_token": "RT-1",
            "expiresAt": now - 1000,
            "refreshExpiresAt": now + 86_400_000,
            "refreshedAt": 1000,
            "note": "keep-note",
            "workbuddy_auth": {"keep": true},
        })
    }

    #[test]
    fn active_keepalive_only_refreshes_near_expiry() {
        let now = 1_000_000_000_000i64;
        let day = 24 * 3600 * 1000i64;
        // 活跃账号即使 keep_days=0，也仅在临近过期时轮换。
        assert!(!keepalive_should_refresh(
            Some(now + 10 * day),
            Some(now + 30 * day),
            0,
            true,
            now
        ));
        assert!(keepalive_should_refresh(
            Some(now + 2 * day),
            Some(now + 30 * day),
            0,
            true,
            now
        ));
        // 任一期限临近（access / refresh）都要刷新。
        assert!(keepalive_should_refresh(
            Some(now + 30 * day),
            Some(now + 2 * day),
            0,
            true,
            now
        ));
        // 配置更大余量时按配置提前刷新。
        assert!(!keepalive_should_refresh(
            Some(now + 5 * day),
            Some(now + 30 * day),
            3,
            true,
            now
        ));
        assert!(keepalive_should_refresh(
            Some(now + 5 * day),
            Some(now + 30 * day),
            7,
            true,
            now
        ));
        // 非活跃账号维持原语义。
        assert!(keepalive_should_refresh(
            Some(now + 30 * day),
            Some(now + 60 * day),
            0,
            false,
            now
        ));
        assert!(!keepalive_should_refresh(
            Some(now + 5 * day),
            None,
            3,
            false,
            now
        ));
        assert!(keepalive_should_refresh(
            Some(now + 2 * day),
            None,
            3,
            false,
            now
        ));
    }

    #[test]
    fn sync_prefers_newer_plain_snapshot_and_ignores_stale_or_encrypted() {
        let mut account = active_plain_account(now_ms());
        let stale = auth_snapshot("u-1", json!("stale-at"), json!("stale-rt"), 500);
        assert!(!sync_account_from_auth_snapshot(&mut account, &stale));
        assert_eq!(account["access_token"], "AT-1");

        let newer = auth_snapshot("u-1", json!("new-at"), json!("new-rt"), 3000);
        assert!(sync_account_from_auth_snapshot(&mut account, &newer));
        assert_eq!(account["access_token"], "new-at");
        assert_eq!(account["refresh_token"], "new-rt");
        assert_eq!(account["refreshedAt"], 3000);

        let encrypted = auth_snapshot(
            "u-1",
            json!({"$wbEncrypted": 1, "envelope": "x"}),
            json!({"$wbEncrypted": 1, "envelope": "y"}),
            5000,
        );
        assert!(!sync_account_from_auth_snapshot(&mut account, &encrypted));
        assert_eq!(account["access_token"], "new-at");

        let other = auth_snapshot("u-2", json!("other-at"), json!("other-rt"), 6000);
        assert!(!sync_account_from_auth_snapshot(&mut account, &other));
        assert_eq!(account["access_token"], "new-at");
    }

    #[tokio::test]
    async fn refresh_success_writes_back_to_active_info_and_preserves_fields() {
        let env = TempRefreshEnv::new();
        let account = active_plain_account(now_ms());
        env.write_account(&account);
        env.write_auth(&auth_snapshot("u-1", json!("AT-1"), json!("RT-1"), 1000));

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_fetch = calls.clone();
        let result =
            refresh_account_token_at(account, &env.accounts, &env.auth, move |_url, headers| {
                calls_for_fetch.fetch_add(1, Ordering::SeqCst);
                assert_eq!(
                    headers.get("X-Refresh-Token").map(String::as_str),
                    Some("RT-1")
                );
                async move { refresh_success("AT-2", "RT-2") }
            })
            .await;

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(result["access_token"], "AT-2");
        assert_eq!(result["refresh_token"], "RT-2");
        assert!(result.get("needs_relogin").is_none());

        let disk = env.read_account();
        assert_eq!(disk["access_token"], "AT-2");
        assert_eq!(disk["refresh_token"], "RT-2");
        assert_eq!(disk["note"], "keep-note");
        assert_eq!(disk["workbuddy_auth"], json!({"keep": true}));

        let info = env.read_auth();
        assert_eq!(info["auth"]["accessToken"], "AT-2");
        assert_eq!(info["auth"]["refreshToken"], "RT-2");
        assert_eq!(info["auth"]["scope"], "openid profile");
        assert_eq!(info["auth"]["sessionState"], "sess-1");
        assert_eq!(info["allAccounts"][0]["uid"], "u-1");
    }

    #[tokio::test]
    async fn concurrent_refresh_same_account_only_fetches_once() {
        let env = TempRefreshEnv::new();
        let account = active_plain_account(now_ms());
        env.write_account(&account);
        env.write_auth(&auth_snapshot("u-1", json!("AT-1"), json!("RT-1"), 1000));

        let calls = Arc::new(AtomicUsize::new(0));
        let fetch = {
            let calls = calls.clone();
            move |_url: String, _headers: HashMap<String, String>| {
                let calls = calls.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    refresh_success("AT-2", "RT-2")
                }
            }
        };
        let (first, second) = tokio::join!(
            refresh_account_token_at(account.clone(), &env.accounts, &env.auth, &fetch),
            refresh_account_token_at(account.clone(), &env.accounts, &env.auth, &fetch),
        );

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "同一账号并发刷新只能发出一次请求"
        );
        assert_eq!(first["access_token"], "AT-2");
        assert_eq!(second["access_token"], "AT-2");
        let info = env.read_auth();
        assert_eq!(info["auth"]["accessToken"], "AT-2");
    }

    #[tokio::test]
    async fn refresh_syncs_newer_plain_info_without_rotating() {
        let env = TempRefreshEnv::new();
        let account = active_plain_account(now_ms());
        env.write_account(&account);
        env.write_auth(&auth_snapshot("u-1", json!("AT-1b"), json!("RT-1b"), 2000));

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_fetch = calls.clone();
        let result =
            refresh_account_token_at(account, &env.accounts, &env.auth, move |_url, _headers| {
                calls_for_fetch.fetch_add(1, Ordering::SeqCst);
                async move { refresh_success("AT-2", "RT-2") }
            })
            .await;

        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "WorkBuddy 已刷新的明文登录态应直接采用，不再轮换"
        );
        assert_eq!(result["access_token"], "AT-1b");
        assert_eq!(result["refresh_token"], "RT-1b");
        assert_eq!(env.read_account()["access_token"], "AT-1b");
        assert_eq!(env.read_auth()["auth"]["accessToken"], "AT-1b");
    }

    #[tokio::test]
    async fn refresh_success_does_not_overwrite_info_changed_mid_flight() {
        let env = TempRefreshEnv::new();
        let account = active_plain_account(now_ms());
        env.write_account(&account);
        env.write_auth(&auth_snapshot("u-1", json!("AT-1"), json!("RT-1"), 1000));

        let auth_path = env.auth.clone();
        let result =
            refresh_account_token_at(account, &env.accounts, &env.auth, move |_url, _headers| {
                let auth_path = auth_path.clone();
                async move {
                    // 模拟刷新请求期间 WorkBuddy 自己把 `.info` 更新到新 token。
                    std::fs::write(
                        &auth_path,
                        serde_json::to_string(&auth_snapshot(
                            "u-1",
                            json!("AT-workbuddy"),
                            json!("RT-workbuddy"),
                            5000,
                        ))
                        .unwrap(),
                    )
                    .unwrap();
                    refresh_success("AT-2", "RT-2")
                }
            })
            .await;

        assert_eq!(result["access_token"], "AT-2");
        let info = env.read_auth();
        assert_eq!(info["auth"]["accessToken"], "AT-workbuddy");
        assert_eq!(info["auth"]["refreshToken"], "RT-workbuddy");
    }

    #[tokio::test]
    async fn refresh_failure_adopts_newer_plain_info_and_retries() {
        let env = TempRefreshEnv::new();
        let account = active_plain_account(now_ms());
        env.write_account(&account);
        env.write_auth(&auth_snapshot("u-1", json!("AT-1"), json!("RT-1"), 1000));

        let calls = Arc::new(AtomicUsize::new(0));
        let fetch = {
            let calls = calls.clone();
            let auth_path = env.auth.clone();
            move |_url: String, headers: HashMap<String, String>| {
                let calls = calls.clone();
                let auth_path = auth_path.clone();
                async move {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        // 请求期间 / 之前 WorkBuddy 已经轮换出更新的明文 token。
                        std::fs::write(
                            &auth_path,
                            serde_json::to_string(&auth_snapshot(
                                "u-1",
                                json!("AT-1b"),
                                json!("RT-1b"),
                                2000,
                            ))
                            .unwrap(),
                        )
                        .unwrap();
                        json!({"code": 401, "message": "invalid refresh token"})
                    } else {
                        assert_eq!(
                            headers.get("X-Refresh-Token").map(String::as_str),
                            Some("RT-1b")
                        );
                        refresh_success("AT-2", "RT-2")
                    }
                }
            }
        };
        let result = refresh_account_token_at(account, &env.accounts, &env.auth, &fetch).await;

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(result["access_token"], "AT-2");
        assert_eq!(result["refresh_token"], "RT-2");
        assert!(result.get("needs_relogin").is_none());
        let disk = env.read_account();
        assert_eq!(disk["access_token"], "AT-2");
        assert_eq!(disk["refresh_token"], "RT-2");
        assert!(disk.get("needs_relogin").is_none());
        let info = env.read_auth();
        assert_eq!(info["auth"]["accessToken"], "AT-2");
        assert_eq!(info["auth"]["refreshToken"], "RT-2");
        assert_eq!(info["auth"]["scope"], "openid profile");
    }

    #[tokio::test]
    async fn refresh_failure_with_encrypted_info_marks_relogin_without_overwriting() {
        let env = TempRefreshEnv::new();
        let account = active_plain_account(now_ms());
        env.write_account(&account);
        env.write_auth(&auth_snapshot(
            "u-1",
            json!({"$wbEncrypted": 1, "envelope": "enc-at"}),
            json!({"$wbEncrypted": 1, "envelope": "enc-rt"}),
            2000,
        ));
        let original_info = std::fs::read(&env.auth).unwrap();

        let result = refresh_account_token_at(
            account,
            &env.accounts,
            &env.auth,
            |_url, _headers| async move {
                json!({"code": 401, "message": "invalid refresh token"})
            },
        )
        .await;

        assert_eq!(result["needs_relogin"], true);
        assert_eq!(result["access_token"], "AT-1");
        let reason = result["needs_relogin_reason"].as_str().unwrap_or("");
        assert!(
            reason.contains("加密凭据"),
            "失败原因应说明活跃登录态为加密凭据：{reason}"
        );
        assert_eq!(
            std::fs::read(&env.auth).unwrap(),
            original_info,
            "WorkBuddy 的加密登录态不得被覆盖"
        );
        let disk = env.read_account();
        assert_eq!(disk["needs_relogin"], true);
        assert_eq!(disk["access_token"], "AT-1");
    }

    fn encrypted_snapshot(uid: &str, last_refresh: i64) -> Value {
        auth_snapshot(
            uid,
            json!({"$wbEncrypted": 1, "envelope": "enc-at"}),
            json!({"$wbEncrypted": 1, "envelope": "enc-rt"}),
            last_refresh,
        )
    }

    #[test]
    fn plaintext_credential_block_reason_covers_native_encrypted_and_relogin_states() {
        let env = TempRefreshEnv::new();
        let mut account = active_plain_account(now_ms());
        account.as_object_mut().unwrap().remove("workbuddy_auth");
        assert!(
            plaintext_credential_block_reason_at(&account, &env.auth).is_none(),
            "普通明文账号不应被拦截"
        );

        // 当前活跃 `.info` 同 uid 且为加密信封：原生登录态，不应使用账号库旧明文。
        env.write_auth(&encrypted_snapshot("u-1", 2000));
        let reason = plaintext_credential_block_reason_at(&account, &env.auth)
            .expect("原生加密登录态应被拦截");
        assert!(reason.contains("原生登录态"), "{reason}");

        // 非活跃、无新鲜快照但已标失效：不再发旧明文请求回显 401。
        let mut other = account.clone();
        other["uid"] = json!("u-2");
        other["needs_relogin"] = json!(true);
        other["needs_relogin_reason"] = json!("刷新失败(code=401)");
        let reason =
            plaintext_credential_block_reason_at(&other, &env.auth).expect("已失效账号应被拦截");
        assert!(reason.contains("重新登录"), "{reason}");

        // 非活跃但有可恢复的新鲜加密快照：同样不可读积分，但给出准确说明。
        let mut snapped = other;
        snapped.as_object_mut().unwrap().remove("needs_relogin");
        snapped["workbuddy_auth"] = encrypted_snapshot("u-2", 3000);
        let reason = plaintext_credential_block_reason_at(&snapped, &env.auth)
            .expect("加密快照账号应被拦截");
        assert!(reason.contains("加密凭据快照"), "{reason}");

        // 快照时间等于明文刷新时间：只是同一链被 WorkBuddy 重新加密为信封，
        // 明文链仍是最新，不应拦截积分 / 签到 / 保活。
        let mut same_chain = active_plain_account(now_ms());
        same_chain["uid"] = json!("u-3");
        same_chain["refreshedAt"] = json!(3000);
        same_chain["workbuddy_auth"] = encrypted_snapshot("u-3", 3000);
        assert!(
            plaintext_credential_block_reason_at(&same_chain, &env.auth).is_none(),
            "同一链的加密快照（非活跃）不应拦截明文请求"
        );
        // 活跃 `.info` 同 uid 加密但时间相等：同样是当前链，不拦截。
        env.write_auth(&encrypted_snapshot("u-3", 3000));
        assert!(
            plaintext_credential_block_reason_at(&same_chain, &env.auth).is_none(),
            "同一链的加密快照（活跃）不应拦截明文请求"
        );

        // 快照或活跃 `.info` 明确晚于明文刷新时间：明文链可能已被取代，仍拦截。
        env.write_auth(&encrypted_snapshot("u-3", 4000));
        assert!(
            plaintext_credential_block_reason_at(&same_chain, &env.auth)
                .is_some_and(|reason| reason.contains("原生登录态")),
            "更新的活跃加密链应拦截旧明文"
        );
    }
}
