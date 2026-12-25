//! WorkBuddy 档位（国内版 / 国际版）的单一事实来源。
//!
//! 档位差异（域名、登录态文件、应用身份、数据根、能力声明）只允许从这里取，
//! 其它模块不得再出现档位相关字面量。缺省档位为 `Cn`，历史数据零迁移。

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

use crate::modules::config::{
    home_dir, CHECKIN_API_PREFIX, WORKBUDDY_API_ENDPOINT, WORKBUDDY_API_PREFIX, WORKBUDDY_PLATFORM,
};

/// 国际版 API 基址。
const AI_API_ENDPOINT: &str = "https://www.workbuddy.ai";
/// 国内版 WorkBuddy 官网 / 新链业务 API 基址（凭据签发域为 workbuddy.cn 时使用）。
const CN_WORKBUDDY_ENDPOINT: &str = "https://www.workbuddy.cn";
/// 国际版 CodeBuddy 业务 API 基址（凭据签发域为 codebuddy.ai 时使用）。
const AI_CODEBUDDY_ENDPOINT: &str = "https://www.codebuddy.ai";
/// 国际版 OAuth `platform` 参数。
const AI_OAUTH_PLATFORM: &str = "workbuddy-ai";
/// 账号 / 响应 `domain` 判据：该后缀视为国际版。
const AI_DOMAIN_SUFFIX: &str = ".workbuddy.ai";
/// 国际版 billing 接口前缀（实测形态；国内版为 config 里的 `/v2/billing/meter`）。
const AI_BILLING_PREFIX: &str = "/billing/meter";

/// CodeBuddy 系产品域：国内版（客户端 `product.json` 的 internalDomain 成员）。
const CN_CODEBUDDY_DOMAIN: &str = "www.codebuddy.cn";
/// CodeBuddy 系产品域：国际版（客户端 `product.json` 的 externalDomain 成员）。
const AI_CODEBUDDY_DOMAIN: &str = "www.codebuddy.ai";

const CN_AUTH_FILE_NAME: &str = "workbuddy-desktop.info";
const AI_AUTH_FILE_NAME: &str = "workbuddy-desktop-ai.info";
const CN_DATA_ROOT: &str = ".workbuddy";
const AI_DATA_ROOT: &str = ".workbuddy-ai";

const CN_WINDOWS_IMAGES: [&str; 1] = ["WorkBuddy"];
const AI_WINDOWS_IMAGES: [&str; 1] = ["WorkBuddyAI"];

const CN_MACOS_APPS: [&str; 1] = ["WorkBuddy.app"];
const AI_MACOS_APPS: [&str; 1] = ["WorkBuddy AI.app"];
const CN_MACOS_BUNDLE_ID: &str = "com.tencent.workbuddy.mac";
const AI_MACOS_BUNDLE_ID: &str = "com.workbuddy.workbuddy-ai";

const CN_LINUX_APP: &str = "/usr/bin/workbuddy";
const AI_LINUX_APP: &str = "/usr/bin/workbuddy-ai";

/// 目标平台。登录态文件目录按平台分支；显式取值便于单测覆盖三平台。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // 非当前平台的变体只在本模块单测中构造
pub(crate) enum HostOs {
    Macos,
    Windows,
    Linux,
}

impl HostOs {
    fn current() -> Self {
        #[cfg(target_os = "macos")]
        return Self::Macos;
        #[cfg(target_os = "windows")]
        return Self::Windows;
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        return Self::Linux;
    }
}

/// 注入 CodeBuddy 系目标（VS Code 扩展 / CN IDE / 国际版 IDE）前的产品域规范化。
///
/// WorkBuddy 客户端首次登录写下的 `www.workbuddy.{cn,ai}` 不在 CodeBuddy 客户端
/// `product.json` 的 internalDomain / externalDomain 列表里，扩展会把它归类为
/// `selfhosted`——该分支会读取「企业版端点」设置（`enterpriseEndpoint`），用户一旦配置
/// 就会把请求打到那个端点。这里只映射两个已知产品域；其它域（企业自建 / iOA /
/// cloudHosted / 已是 codebuddy 域）原样透传；空域按档位补产品默认域（避免国际版账号
/// 空域回落到国内默认端点）。WorkBuddy 桌面目标不经过这里，保持原域。
pub fn codebuddy_domain_for(domain: &str, variant: WbVariant) -> String {
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return variant.codebuddy_domain().to_string();
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "www.workbuddy.cn" | "workbuddy.cn" => CN_CODEBUDDY_DOMAIN.to_string(),
        "www.workbuddy.ai" | "workbuddy.ai" => AI_CODEBUDDY_DOMAIN.to_string(),
        _ => trimmed.to_string(),
    }
}

/// 将 URL / 域名字段归一化为小写 host：去 scheme、userinfo、端口、路径与结尾点。
///
/// 只接受常规 DNS 主机名；空值、非法字符、空标签、IPv6 字面量等一律返回 `None`。
fn normalized_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let rest = match trimmed.split_once("://") {
        Some((scheme, rest)) => {
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return None;
            }
            rest
        }
        None => trimmed,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.starts_with('[') {
        return None;
    }
    let host = authority.split(':').next().unwrap_or("");
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let valid = labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    valid.then_some(host)
}

/// 解析 JWT access_token payload 的 `iss` 并返回签发域 host；非 JWT / 解析失败返回 `None`。
pub fn token_issuer_host(access_token: &str) -> Option<String> {
    use base64::Engine as _;
    let payload_part = access_token.trim().split('.').nth(1)?;
    if payload_part.is_empty() {
        return None;
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_part.trim_end_matches('='))
        .ok()?;
    let payload: Value = serde_json::from_slice(&decoded).ok()?;
    let issuer = payload.get("iss")?.as_str()?;
    normalized_host(issuer)
}

/// 官方根域 → 本档位固定业务 API 基址；只认官方根域本身或其子域，拒绝相似域名。
fn official_api_endpoint_for_host(variant: WbVariant, host: &str) -> Option<&'static str> {
    let bare = host.strip_prefix("www.").unwrap_or(host);
    let roots_and_endpoints: &[(&str, &str)] = match variant {
        WbVariant::Cn => &[
            ("workbuddy.cn", CN_WORKBUDDY_ENDPOINT),
            ("codebuddy.cn", WORKBUDDY_API_ENDPOINT),
        ],
        WbVariant::Ai => &[
            ("workbuddy.ai", AI_API_ENDPOINT),
            ("codebuddy.ai", AI_CODEBUDDY_ENDPOINT),
        ],
    };
    for (root, endpoint) in roots_and_endpoints {
        if bare == *root || bare.ends_with(&format!(".{root}")) {
            return Some(endpoint);
        }
    }
    None
}

/// 域名是否为国际版域（只认后缀，避免相似域名被误判）。
fn has_ai_domain_suffix(domain: &str) -> bool {
    domain
        .trim()
        .to_ascii_lowercase()
        .ends_with(AI_DOMAIN_SUFFIX)
}

/// WorkBuddy 档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WbVariant {
    /// 国内版。
    Cn,
    /// 国际版。
    Ai,
}

impl WbVariant {
    /// 全部档位（遍历入口，如按档位轮询/展示）。
    pub const ALL: [WbVariant; 2] = [WbVariant::Cn, WbVariant::Ai];

    /// 档位名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cn => "cn",
            Self::Ai => "ai",
        }
    }

    /// 解析档位字符串；未知/空/缺省一律回落国内版（向后兼容）。
    pub fn parse(raw: Option<&str>) -> Self {
        match raw
            .map(str::trim)
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "ai" | "intl" | "global" => Self::Ai,
            _ => Self::Cn,
        }
    }

    /// 从账号记录判定档位：显式 `variant` 字段优先，其次 `domain` 后缀兜底。
    pub fn from_account(acc: &Value) -> Self {
        if let Some(raw) = acc.get("variant").and_then(Value::as_str).map(str::trim) {
            if !raw.is_empty() {
                return Self::parse(Some(raw));
            }
        }
        if has_ai_domain_suffix(acc.get("domain").and_then(Value::as_str).unwrap_or("")) {
            Self::Ai
        } else {
            Self::Cn
        }
    }

    /// 域名是否与本档位相符。
    ///
    /// 国际版期望 `.workbuddy.ai` 后缀，国内版期望非该后缀；空域名无法判定，
    /// 视为相符（由调用方按各自的兼容策略决定是否放行）。
    pub fn matches_domain(self, domain: &str) -> bool {
        let domain = domain.trim();
        if domain.is_empty() {
            return true;
        }
        match self {
            Self::Ai => has_ai_domain_suffix(domain),
            Self::Cn => !has_ai_domain_suffix(domain),
        }
    }

    // -----------------------------------------------------------------------
    // 网络
    // -----------------------------------------------------------------------

    /// API 基址。
    pub fn api_endpoint(self) -> &'static str {
        match self {
            Self::Cn => WORKBUDDY_API_ENDPOINT,
            Self::Ai => AI_API_ENDPOINT,
        }
    }

    /// 业务 API 基址（按凭据签发域解析）：取 access_token（JWT）的 `iss` host，
    /// 命中本档位官方根域时返回对应固定基址；非 JWT、缺 `iss` 或非官方域返回 `None`。
    pub fn api_endpoint_for_token(self, access_token: &str) -> Option<&'static str> {
        let host = token_issuer_host(access_token)?;
        official_api_endpoint_for_host(self, &host)
    }

    /// 业务 API 基址（按账号记录的 `domain`）：同样只认官方根域，未知域返回 `None`。
    pub fn api_endpoint_for_domain(self, domain: &str) -> Option<&'static str> {
        let host = normalized_host(domain)?;
        official_api_endpoint_for_host(self, &host)
    }

    /// 设备码流程接口前缀（两档位相同）。
    pub fn api_prefix(self) -> &'static str {
        WORKBUDDY_API_PREFIX
    }

    /// CodeBuddy 系目标的规范产品域（注入会话时使用）。
    pub fn codebuddy_domain(self) -> &'static str {
        match self {
            Self::Cn => CN_CODEBUDDY_DOMAIN,
            Self::Ai => AI_CODEBUDDY_DOMAIN,
        }
    }

    /// OAuth `platform` 参数。
    pub fn oauth_platform(self) -> &'static str {
        match self {
            Self::Cn => WORKBUDDY_PLATFORM,
            Self::Ai => AI_OAUTH_PLATFORM,
        }
    }

    /// billing 接口路径候选（顺序即回落顺序）。
    ///
    /// 国内版只返回给定路径本身，与改造前逐字一致；国际版实测走
    /// `/billing/meter/...`，故先试去掉 `/v2` 的形态，再回落 `/v2/...`。
    /// **只有 HTTP 404 才允许换下一个候选**（401/10085/传输错误都不是路径问题）。
    pub fn billing_paths(self, path: &str) -> Vec<String> {
        match self {
            Self::Cn => vec![path.to_string()],
            Self::Ai => {
                let primary = path
                    .strip_prefix(CHECKIN_API_PREFIX)
                    .map(|rest| format!("{AI_BILLING_PREFIX}{rest}"))
                    .unwrap_or_else(|| path.to_string());
                let fallback = format!("/v2{primary}");
                if fallback == primary {
                    vec![primary]
                } else {
                    vec![primary, fallback]
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // 本地
    // -----------------------------------------------------------------------
    /// 官方登录态文件路径（两档位同目录、不同文件）。
    ///
    /// WorkBuddy 5.13 起把凭据从 `CodeBuddyExtension/Data/Public/auth/` 迁到
    /// `<data_root>/auth/`（国内版 `~/.workbuddy`，国际版 `~/.workbuddy-ai`）。
    /// 选路判据与 5.13.1 自带的 `auth-storage-paths.js` 一致：新路径的
    /// `.info` / `.info.logged-out` / `.info.migrated` 任一存在即认定已迁移，
    /// 写入新路径；否则回退旧路径，兼容 5.12 及更早版本。
    pub fn auth_file_path(self) -> PathBuf {
        self.active_auth_file_path_at(&home_dir(), HostOs::current())
    }

    /// 旧版（≤5.12）登录态路径，保留供回退与测试。
    fn auth_file_path_at(self, home: &Path, os: HostOs) -> PathBuf {
        let dir = match os {
            HostOs::Macos => "Library/Application Support/CodeBuddyExtension/Data/Public/auth",
            HostOs::Windows => "AppData/Local/CodeBuddyExtension/Data/Public/auth",
            HostOs::Linux => ".local/share/CodeBuddyExtension/Data/Public/auth",
        };
        home.join(dir).join(self.auth_file_name())
    }

    /// 5.13+ 登录态路径：`<data_root>/auth/<文件名>`。
    fn new_auth_file_path_at(self, home: &Path) -> PathBuf {
        home.join(match self {
            Self::Cn => CN_DATA_ROOT,
            Self::Ai => AI_DATA_ROOT,
        })
        .join("auth")
        .join(self.auth_file_name())
    }

    /// 按 WorkBuddy 实际迁移状态选择生效路径。
    ///
    /// 5.13.1 的 `resolveAuthFileForSyncRead` 判据：新文件、退出标记、迁移标记
    /// 三者任一存在即锁定新路径。这样处理后：
    /// - 已升级到 5.13 并启动过（有 `.migrated` 或新 `.info`）：写新路径，切换生效；
    /// - 仍是 5.12 或未启动过的新装：写旧路径，由 WorkBuddy 启动迁移逻辑接管。
    fn active_auth_file_path_at(self, home: &Path, os: HostOs) -> PathBuf {
        let new_path = self.new_auth_file_path_at(home);
        let mut logged_out = new_path.as_os_str().to_os_string();
        logged_out.push(".logged-out");
        let mut migrated = new_path.as_os_str().to_os_string();
        migrated.push(".migrated");
        let settled = new_path.exists()
            || PathBuf::from(logged_out).exists()
            || PathBuf::from(migrated).exists();
        if settled {
            new_path
        } else {
            self.auth_file_path_at(home, os)
        }
    }

    /// 登录态文件名。
    fn auth_file_name(self) -> &'static str {
        match self {
            Self::Cn => CN_AUTH_FILE_NAME,
            Self::Ai => AI_AUTH_FILE_NAME,
        }
    }

    /// 切换前备份文件名（两档位可区分，避免同名互相覆盖）。
    pub fn backup_file_name(self, ts: &str) -> String {
        let stem = self.auth_file_name().trim_end_matches(".info");
        format!("{stem}.{ts}.info")
    }

    /// 客户端数据根。
    pub fn data_root(self) -> PathBuf {
        home_dir().join(match self {
            Self::Cn => CN_DATA_ROOT,
            Self::Ai => AI_DATA_ROOT,
        })
    }

    /// exe 路径缓存的分键（与档位名同形，独立方法便于将来单独演进盘上格式）。
    pub fn exe_cache_key(self) -> &'static str {
        self.as_str()
    }

    // -----------------------------------------------------------------------
    // 应用身份
    // -----------------------------------------------------------------------

    /// Windows 映像名（精确等价匹配，忽略 `.exe` 与大小写）。
    pub fn windows_image_names(self) -> &'static [&'static str] {
        match self {
            Self::Cn => &CN_WINDOWS_IMAGES,
            Self::Ai => &AI_WINDOWS_IMAGES,
        }
    }

    /// macOS app 名（候选目录与进程模式的主名）。
    pub fn macos_app_names(self) -> &'static [&'static str] {
        match self {
            Self::Cn => &CN_MACOS_APPS,
            Self::Ai => &AI_MACOS_APPS,
        }
    }

    /// macOS 优雅退出用的 bundle id。
    pub fn macos_bundle_id(self) -> &'static str {
        match self {
            Self::Cn => CN_MACOS_BUNDLE_ID,
            Self::Ai => AI_MACOS_BUNDLE_ID,
        }
    }

    /// macOS app 路径探测全失败时的回落路径。
    pub fn macos_default_app_path(self) -> PathBuf {
        Path::new("/Applications").join(self.macos_app_names()[0])
    }

    /// Linux 默认可执行文件路径。
    pub fn linux_app_path(self) -> PathBuf {
        PathBuf::from(match self {
            Self::Cn => CN_LINUX_APP,
            Self::Ai => AI_LINUX_APP,
        })
    }

    /// Linux 进程查询模式。
    pub fn linux_process_pattern(self) -> &'static str {
        match self {
            Self::Cn => "workbuddy",
            Self::Ai => "workbuddy-ai",
        }
    }

    // -----------------------------------------------------------------------
    // 能力声明
    // -----------------------------------------------------------------------

    /// 成长中心（派猫猫旅行）仅国内版开放。
    pub fn supports_travel(self) -> bool {
        matches!(self, Self::Cn)
    }

    /// 该档位是否支持签到，**同时门控请求与待签到集合**。
    ///
    /// 国际版没有签到接口：签到链路（自动周期、一键签到、单账号）在发起任何请求前
    /// 一律跳过国际版账号（见 `checkin::checkin_account`）。它们因此永不产生签到
    /// 日志，也不计入「今天是否全部已签到」的待签到集合，否则托盘会一直显示
    /// 「可签到」（见 `checkin::accounts_checked_in_today`）。
    pub fn supports_checkin(self) -> bool {
        matches!(self, Self::Cn)
    }

    /// 是否支持切换时复制会话（能力探测，见 `session::session_copy_supported_at`）。
    ///
    /// 不能按档位写死：国际版数据根与国内版**不同构**（实测无 `projects/`），
    /// 必须探测数据根的实际能力（design D6）。
    pub fn supports_session_copy(self) -> bool {
        crate::modules::session::session_copy_supported_at(&self.data_root())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_is_backward_compatible() {
        assert_eq!(WbVariant::parse(None), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some("")), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some("   ")), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some("cn")), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some(" CN ")), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some("unknown")), WbVariant::Cn);
        assert_eq!(WbVariant::parse(Some("ai")), WbVariant::Ai);
        assert_eq!(WbVariant::parse(Some("AI")), WbVariant::Ai);
        assert_eq!(WbVariant::parse(Some("intl")), WbVariant::Ai);
        assert_eq!(WbVariant::parse(Some("global")), WbVariant::Ai);
    }

    #[test]
    fn from_account_prefers_explicit_field_then_domain() {
        assert_eq!(WbVariant::from_account(&json!({})), WbVariant::Cn);
        assert_eq!(
            WbVariant::from_account(&json!({"domain": "www.codebuddy.cn"})),
            WbVariant::Cn
        );
        assert_eq!(
            WbVariant::from_account(&json!({"variant": "ai"})),
            WbVariant::Ai
        );
        assert_eq!(
            WbVariant::from_account(&json!({"variant": "cn", "domain": "www.workbuddy.ai"})),
            WbVariant::Cn,
            "显式字段优先于域名兜底"
        );
        assert_eq!(
            WbVariant::from_account(&json!({"variant": "  ", "domain": "www.workbuddy.ai"})),
            WbVariant::Ai,
            "字段为空时回落域名判定"
        );
        assert_eq!(
            WbVariant::from_account(&json!({"domain": "www.workbuddy.ai"})),
            WbVariant::Ai
        );
        assert_eq!(
            WbVariant::from_account(&json!({"domain": "www.workbuddy.ai.evil.com"})),
            WbVariant::Cn,
            "只认后缀，不允许相似域名误判"
        );
    }

    #[test]
    fn serde_round_trip_uses_lowercase_names() {
        assert_eq!(serde_json::to_string(&WbVariant::Cn).unwrap(), "\"cn\"");
        assert_eq!(serde_json::to_string(&WbVariant::Ai).unwrap(), "\"ai\"");
        assert_eq!(
            serde_json::from_str::<WbVariant>("\"ai\"").unwrap(),
            WbVariant::Ai
        );
        assert_eq!(WbVariant::ALL.map(|v| v.as_str()), ["cn", "ai"]);
    }

    #[test]
    fn auth_file_path_covers_three_platforms() {
        let home = Path::new("/home/tester");
        // 比较 Path 而非 to_string_lossy：Windows 的 Path::join 产出 `\` 分隔符，
        // 写死正斜杠的字符串断言会在 Windows 上失败——分隔符不是被测行为的一部分。
        let cn = WbVariant::Cn.auth_file_path_at(home, HostOs::Macos);
        assert_eq!(
            cn,
            home.join("Library/Application Support/CodeBuddyExtension/Data/Public/auth")
                .join("workbuddy-desktop.info")
        );
        let cn_win = WbVariant::Cn.auth_file_path_at(home, HostOs::Windows);
        assert_eq!(
            cn_win,
            home.join("AppData/Local/CodeBuddyExtension/Data/Public/auth")
                .join("workbuddy-desktop.info")
        );
        let cn_linux = WbVariant::Cn.auth_file_path_at(home, HostOs::Linux);
        assert_eq!(
            cn_linux,
            home.join(".local/share/CodeBuddyExtension/Data/Public/auth")
                .join("workbuddy-desktop.info")
        );

        for os in [HostOs::Macos, HostOs::Windows, HostOs::Linux] {
            let ai = WbVariant::Ai.auth_file_path_at(home, os);
            assert!(
                ai.to_string_lossy().ends_with("workbuddy-desktop-ai.info"),
                "国际版文件名: {ai:?}"
            );
            assert_eq!(
                ai.parent(),
                WbVariant::Cn.auth_file_path_at(home, os).parent(),
                "两档位同目录不同文件"
            );
        }
    }

    /// 5.13+ 新路径形态国内版 / 国际版各就各位。
    #[test]
    fn new_auth_file_path_uses_data_root_auth() {
        let home = Path::new("/home/tester");
        assert_eq!(
            WbVariant::Cn.new_auth_file_path_at(home),
            home.join(".workbuddy")
                .join("auth")
                .join("workbuddy-desktop.info")
        );
        assert_eq!(
            WbVariant::Ai.new_auth_file_path_at(home),
            home.join(".workbuddy-ai")
                .join("auth")
                .join("workbuddy-desktop-ai.info")
        );
    }

    /// 迁移判据：无标记时回退旧路径，三种标记任一存在即切到新路径。
    /// 用独立临时目录，互不干扰，也不依赖本机真实安装状态。
    #[test]
    fn active_auth_file_path_follows_migration_state() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "wb-switch-auth-path-test-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let home = root.as_path();
        let legacy = WbVariant::Cn.auth_file_path_at(home, HostOs::Windows);
        let new_path = WbVariant::Cn.new_auth_file_path_at(home);

        // 1) 空目录：回退旧路径（5.12 / 未启动过的新装）
        assert_eq!(
            WbVariant::Cn.active_auth_file_path_at(home, HostOs::Windows),
            legacy
        );

        // 2) 只有新 .file → 新路径
        std::fs::create_dir_all(new_path.parent().unwrap()).unwrap();
        std::fs::write(&new_path, b"{}").unwrap();
        assert_eq!(
            WbVariant::Cn.active_auth_file_path_at(home, HostOs::Windows),
            new_path
        );
        std::fs::remove_file(&new_path).unwrap();

        // 3) 只有 .migrated → 新路径（本机 5.13.1 的实际形态）
        let mut migrated = new_path.as_os_str().to_os_string();
        migrated.push(".migrated");
        let migrated = std::path::PathBuf::from(migrated);
        std::fs::write(&migrated, b"{}").unwrap();
        assert_eq!(
            WbVariant::Cn.active_auth_file_path_at(home, HostOs::Windows),
            new_path
        );
        std::fs::remove_file(&migrated).unwrap();

        // 4) 只有 .logged-out → 新路径（退出标记同样锁定新路径）
        let mut logged_out = new_path.as_os_str().to_os_string();
        logged_out.push(".logged-out");
        let logged_out = std::path::PathBuf::from(logged_out);
        std::fs::write(&logged_out, b"").unwrap();
        assert_eq!(
            WbVariant::Cn.active_auth_file_path_at(home, HostOs::Windows),
            new_path
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn backup_file_names_are_distinguishable() {
        let cn = WbVariant::Cn.backup_file_name("2026-09-15T00-00-00Z");
        let ai = WbVariant::Ai.backup_file_name("2026-09-15T00-00-00Z");
        assert_eq!(cn, "workbuddy-desktop.2026-09-15T00-00-00Z.info");
        assert_eq!(ai, "workbuddy-desktop-ai.2026-09-15T00-00-00Z.info");
        assert_ne!(cn, ai);
    }

    #[test]
    fn data_root_and_cache_keys_are_distinguishable() {
        assert!(WbVariant::Cn.data_root().ends_with(CN_DATA_ROOT));
        assert!(WbVariant::Ai.data_root().ends_with(AI_DATA_ROOT));
        assert_ne!(WbVariant::Cn.data_root(), WbVariant::Ai.data_root());
        assert_eq!(WbVariant::Cn.exe_cache_key(), "cn");
        assert_eq!(WbVariant::Ai.exe_cache_key(), "ai");
    }

    #[test]
    fn network_and_identity_differ_by_variant() {
        assert_eq!(WbVariant::Cn.api_endpoint(), "https://www.codebuddy.cn");
        assert_eq!(WbVariant::Ai.api_endpoint(), "https://www.workbuddy.ai");
        assert_eq!(WbVariant::Cn.api_prefix(), "/v2/plugin");
        assert_eq!(WbVariant::Ai.api_prefix(), "/v2/plugin");
        assert_eq!(WbVariant::Cn.oauth_platform(), "workbuddy");
        assert_eq!(WbVariant::Ai.oauth_platform(), "workbuddy-ai");

        assert_eq!(
            WbVariant::Cn.windows_image_names(),
            ["WorkBuddy"].as_slice()
        );
        assert_eq!(
            WbVariant::Ai.windows_image_names(),
            ["WorkBuddyAI"].as_slice()
        );
        assert_eq!(
            WbVariant::Cn.macos_app_names(),
            ["WorkBuddy.app"].as_slice()
        );
        assert_eq!(
            WbVariant::Ai.macos_app_names(),
            ["WorkBuddy AI.app"].as_slice()
        );
        assert_eq!(WbVariant::Cn.macos_bundle_id(), "com.tencent.workbuddy.mac");
        assert_eq!(
            WbVariant::Ai.macos_bundle_id(),
            "com.workbuddy.workbuddy-ai"
        );
        // 断言父目录与文件名，而不是整串字符串：Windows 上 join 产出 `\`。
        let cn_app = WbVariant::Cn.macos_default_app_path();
        assert_eq!(cn_app.parent(), Some(Path::new("/Applications")));
        assert_eq!(cn_app.file_name().unwrap(), "WorkBuddy.app");
        let ai_app = WbVariant::Ai.macos_default_app_path();
        assert_eq!(ai_app.parent(), Some(Path::new("/Applications")));
        assert_eq!(ai_app.file_name().unwrap(), "WorkBuddy AI.app");
    }

    #[test]
    fn capability_declarations() {
        assert!(WbVariant::Cn.supports_travel());
        assert!(!WbVariant::Ai.supports_travel());
        // 国际版无签到接口：既不参与签到请求，也不参与「今天是否全部已签到」判定。
        assert!(WbVariant::Cn.supports_checkin());
        assert!(!WbVariant::Ai.supports_checkin());
    }

    #[test]
    fn billing_paths_keep_cn_single_and_order_ai_fallback() {
        // 国内版：与改造前逐字一致，只有一个候选。
        assert_eq!(
            WbVariant::Cn.billing_paths("/v2/billing/meter/daily-checkin"),
            vec!["/v2/billing/meter/daily-checkin"]
        );
        assert_eq!(
            WbVariant::Cn.billing_paths("/billing/meter/get-user-resource-summary"),
            vec!["/billing/meter/get-user-resource-summary"]
        );

        // 国际版：先 /billing/meter/...，404 才回落 /v2/billing/meter/...
        assert_eq!(
            WbVariant::Ai.billing_paths("/v2/billing/meter/daily-checkin"),
            vec![
                "/billing/meter/daily-checkin",
                "/v2/billing/meter/daily-checkin"
            ]
        );
        assert_eq!(
            WbVariant::Ai.billing_paths("/billing/meter/get-user-resource-summary"),
            vec![
                "/billing/meter/get-user-resource-summary",
                "/v2/billing/meter/get-user-resource-summary"
            ]
        );
    }

    #[test]
    fn matches_domain_rejects_cross_variant_responses() {
        assert!(WbVariant::Ai.matches_domain("www.workbuddy.ai"));
        assert!(WbVariant::Ai.matches_domain(" WWW.WORKBUDDY.AI "));
        assert!(!WbVariant::Ai.matches_domain("www.codebuddy.cn"));
        assert!(!WbVariant::Ai.matches_domain("www.workbuddy.ai.evil.com"));

        assert!(WbVariant::Cn.matches_domain("www.codebuddy.cn"));
        assert!(WbVariant::Cn.matches_domain("www.workbuddy.cn"));
        assert!(!WbVariant::Cn.matches_domain("www.workbuddy.ai"));

        // 空域名无法判定：不阻断（由调用方决定兼容策略）。
        assert!(WbVariant::Cn.matches_domain(""));
        assert!(WbVariant::Ai.matches_domain("   "));
    }

    #[test]
    fn codebuddy_domain_normalizes_workbuddy_product_domains() {
        // WorkBuddy 产品域 → 对应 CodeBuddy 产品域（带不带 www 都映射）。
        assert_eq!(
            codebuddy_domain_for("www.workbuddy.cn", WbVariant::Cn),
            "www.codebuddy.cn"
        );
        assert_eq!(
            codebuddy_domain_for("workbuddy.cn", WbVariant::Cn),
            "www.codebuddy.cn"
        );
        assert_eq!(
            codebuddy_domain_for("WWW.WORKBUDDY.AI", WbVariant::Ai),
            "www.codebuddy.ai"
        );

        // 已是 CodeBuddy 域 / 企业自建域 / iOA 域 → 原样透传（不改客户私有部署）。
        assert_eq!(
            codebuddy_domain_for("www.codebuddy.cn", WbVariant::Cn),
            "www.codebuddy.cn"
        );
        assert_eq!(
            codebuddy_domain_for("corp.example.com", WbVariant::Cn),
            "corp.example.com"
        );
        assert_eq!(
            codebuddy_domain_for("tencent.sso.codebuddy.cn", WbVariant::Cn),
            "tencent.sso.codebuddy.cn"
        );

        // 空域 / 纯空白 → 按档位补产品默认域。
        assert_eq!(codebuddy_domain_for("", WbVariant::Cn), "www.codebuddy.cn");
        assert_eq!(
            codebuddy_domain_for("   ", WbVariant::Ai),
            "www.codebuddy.ai"
        );
    }

    fn fake_jwt_with_issuer(issuer: &str) -> String {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = engine.encode(json!({"iss": issuer}).to_string());
        format!("{header}.{payload}.sig")
    }

    #[test]
    fn token_issuer_host_parses_jwt_and_rejects_invalid_values() {
        let token = fake_jwt_with_issuer("https://www.workbuddy.cn/auth/realms/copilot");
        assert_eq!(
            token_issuer_host(&token).as_deref(),
            Some("www.workbuddy.cn")
        );

        // 端口 / 大写 / 结尾点归一化。
        let normalized = fake_jwt_with_issuer("https://WWW.WORKBUDDY.CN.:443/auth/realms/copilot");
        assert_eq!(
            token_issuer_host(&normalized).as_deref(),
            Some("www.workbuddy.cn")
        );

        assert_eq!(token_issuer_host("opaque-token"), None);
        assert_eq!(token_issuer_host("a.@@@.c"), None);
        assert_eq!(
            token_issuer_host("a.e30.c"),
            None,
            "payload 无 iss 应为 None"
        );
        let non_http = fake_jwt_with_issuer("ftp://www.workbuddy.cn/auth");
        assert_eq!(token_issuer_host(&non_http), None);
        let ipv6 = fake_jwt_with_issuer("https://[::1]/auth");
        assert_eq!(token_issuer_host(&ipv6), None);
    }

    #[test]
    fn api_endpoint_for_token_follows_issuer_domain_within_variant() {
        let cn_wb = fake_jwt_with_issuer("https://www.workbuddy.cn/auth/realms/copilot");
        let cn_cb = fake_jwt_with_issuer("https://www.codebuddy.cn/auth/realms/copilot");
        let cn_sub = fake_jwt_with_issuer("https://tencent.sso.codebuddy.cn/auth/realms/copilot");
        let cn_legacy = fake_jwt_with_issuer("https://copilot.tencent.com/auth/realms/copilot");

        assert_eq!(
            WbVariant::Cn.api_endpoint_for_token(&cn_wb),
            Some("https://www.workbuddy.cn")
        );
        assert_eq!(
            WbVariant::Cn.api_endpoint_for_token(&cn_cb),
            Some("https://www.codebuddy.cn")
        );
        assert_eq!(
            WbVariant::Cn.api_endpoint_for_token(&cn_sub),
            Some("https://www.codebuddy.cn"),
            "官方根域的子域映射到固定基址"
        );
        assert_eq!(
            WbVariant::Cn.api_endpoint_for_token(&cn_legacy),
            None,
            "非官方根域 issuer 不由本函数映射"
        );
        assert_eq!(WbVariant::Cn.api_endpoint_for_token("opaque-token"), None);

        let ai_wb = fake_jwt_with_issuer("https://www.workbuddy.ai/auth/realms/copilot");
        let ai_cb = fake_jwt_with_issuer("https://www.codebuddy.ai/auth/realms/copilot");
        assert_eq!(
            WbVariant::Ai.api_endpoint_for_token(&ai_wb),
            Some("https://www.workbuddy.ai")
        );
        assert_eq!(
            WbVariant::Ai.api_endpoint_for_token(&ai_cb),
            Some("https://www.codebuddy.ai")
        );
        // 跨档位签发域与相似域名一律不映射。
        assert_eq!(WbVariant::Ai.api_endpoint_for_token(&cn_cb), None);
        assert_eq!(WbVariant::Cn.api_endpoint_for_token(&ai_wb), None);
        let evil = fake_jwt_with_issuer("https://www.workbuddy.cn.evil.com/auth/realms/copilot");
        assert_eq!(WbVariant::Cn.api_endpoint_for_token(&evil), None);
        let suffix_only = fake_jwt_with_issuer("https://evilworkbuddy.cn/auth/realms/copilot");
        assert_eq!(WbVariant::Cn.api_endpoint_for_token(&suffix_only), None);
    }

    #[test]
    fn api_endpoint_for_domain_only_accepts_official_roots() {
        assert_eq!(
            WbVariant::Cn.api_endpoint_for_domain("www.workbuddy.cn"),
            Some("https://www.workbuddy.cn")
        );
        assert_eq!(
            WbVariant::Cn.api_endpoint_for_domain("workbuddy.cn"),
            Some("https://www.workbuddy.cn")
        );
        assert_eq!(
            WbVariant::Cn.api_endpoint_for_domain("www.codebuddy.cn"),
            Some("https://www.codebuddy.cn")
        );
        assert_eq!(
            WbVariant::Cn.api_endpoint_for_domain("https://www.codebuddy.cn/profile"),
            Some("https://www.codebuddy.cn")
        );
        assert_eq!(
            WbVariant::Cn.api_endpoint_for_domain("attacker.example"),
            None
        );
        assert_eq!(
            WbVariant::Cn.api_endpoint_for_domain("www.workbuddy.cn.evil.com"),
            None
        );
        assert_eq!(
            WbVariant::Ai.api_endpoint_for_domain("www.workbuddy.ai"),
            Some("https://www.workbuddy.ai")
        );
        assert_eq!(
            WbVariant::Ai.api_endpoint_for_domain("www.codebuddy.ai"),
            Some("https://www.codebuddy.ai")
        );
        assert_eq!(
            WbVariant::Ai.api_endpoint_for_domain("www.codebuddy.cn"),
            None
        );
        assert_eq!(WbVariant::Ai.api_endpoint_for_domain(""), None);
    }
}
