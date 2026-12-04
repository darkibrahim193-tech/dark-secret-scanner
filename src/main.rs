//! DARK SECRET SCANNER v3.0.7
//! Secret scanner for folders, GitHub repos and git history.
//! Rust + Regex + offline smart-scoring engine (not cloud AI).
//! Found secrets are never sent anywhere and are always masked in output.
//! Display/output is English-only. Bengali words below are input search
//! patterns only (they are matched against scanned files, never printed).

use regex::Regex;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::OnceLock;
use std::time::Instant;

const VERSION: &str = "3.0.7";
const AUTHOR: &str = "DARK IBRAHIM";
const GITHUB: &str = "github.com/darkibrahim193-tech";
const TELEGRAM: &str = "t.me/DarkSovereign1";
const WEBSITE: &str = "https://darkibrahim193-tech.github.io/";
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const ALLOW_MARKER: &str = "dark-secret-scanner:allow";

// ---------------------------------------------------------------- colors
#[derive(Clone, Copy)]
struct Colors {
    enabled: bool,
}
impl Colors {
    fn new(force_off: bool) -> Self {
        let env_off = env::var_os("NO_COLOR").is_some();
        let tty = io::stdout().is_terminal();
        Colors { enabled: !force_off && !env_off && tty }
    }
    fn paint(&self, code: &str, s: &str) -> String {
        if self.enabled {
            format!("\x1b[{}m{}\x1b[0m", code, s)
        } else {
            s.to_string()
        }
    }
    fn red(&self, s: &str) -> String { self.paint("31", s) }
    fn cyan(&self, s: &str) -> String { self.paint("36", s) }
    fn yellow(&self, s: &str) -> String { self.paint("33", s) }
    fn green(&self, s: &str) -> String { self.paint("32", s) }
    fn bold(&self, s: &str) -> String { self.paint("1", s) }
}

// ---------------------------------------------------------------- banner
fn banner(c: &Colors) -> String {
    let art = [
        r" ____    _    ____  _  __",
        r"|  _ \  / \  |  _ \| |/ /",
        r"| | | |/ _ \ | |_) | ' / ",
        r"| |_| / ___ \|  _ <| . \ ",
        r"|____/_/   \_\_| \_\_|\_\",
        r"  S E C R E T   S C A N N E R",
    ];
    let mut out = String::new();
    for line in art {
        out.push_str(&c.red(line));
        out.push('\n');
    }
    let border = format!("+{}+", "-".repeat(44));
    out.push_str(&c.red(&border));
    out.push('\n');
    let rows: [(&str, &str); 5] = [
        ("Tool    ", "DARK SECRET SCANNER"),
        ("Author  ", AUTHOR),
        ("Version ", VERSION),
        ("GitHub  ", GITHUB),
        ("Telegram", TELEGRAM),
    ];
    for (label, value) in rows {
        let inner = format!(" {}: {}", label, value);
        out.push_str(&format!(
            "{}{}{}\n",
            c.red("|"),
            format!(" {}: {}", c.cyan(label), c.yellow(value))
                + &" ".repeat(44usize.saturating_sub(inner.chars().count())),
            c.red("|")
        ));
    }
    out.push_str(&c.red(&border));
    out.push('\n');
    out
}

fn menu_text(c: &Colors) -> String {
    let border = format!("+{}+", "-".repeat(44));
    let items: [(&str, &str); 5] = [
        ("01", "Scan a folder"),
        ("02", "Scan a GitHub repo URL"),
        ("03", "Scan git history"),
        ("04", "Help"),
        ("00", "Exit"),
    ];
    let mut out = String::new();
    out.push_str(&c.red(&border));
    out.push('\n');
    for (num, label) in items {
        let plain = format!(" [{}] {}", num, label);
        let pad = " ".repeat(44usize.saturating_sub(plain.chars().count()));
        out.push_str(&format!(
            "{} [{}] {}{}{}\n",
            c.red("|"),
            c.yellow(num),
            c.cyan(label),
            pad,
            c.red("|")
        ));
    }
    out.push_str(&c.red(&border));
    out.push('\n');
    out
}

fn help_text() -> String {
    format!(
        "DARK SECRET SCANNER v{VERSION} by {AUTHOR}\n\
         \n\
         USAGE:\n\
         \x20 dark-secret-scanner                  Interactive menu\n\
         \x20 dark-secret-scanner scan <path|url>  Scan a folder or GitHub repo URL\n\
         \x20 dark-secret-scanner history <path>   Scan full git history (deleted secrets too)\n\
         \x20 dark-secret-scanner scan --staged    Scan staged files only (pre-commit)\n\
         \x20 dark-secret-scanner install-hook [path]  Install git pre-commit hook\n\
         \x20 dark-secret-scanner rules            List all detection rules\n\
         \x20 dark-secret-scanner help             This help\n\
         \x20 dark-secret-scanner --version        Show version\n\
         \n\
         OPTIONS (with scan/history):\n\
         \x20 --json <file>       Write masked JSON report (also usable as baseline)\n\
         \x20 --sarif <file>      Write SARIF report (masked)\n\
         \x20 --html <file>       Write HTML report (masked, dark theme)\n\
         \x20 --baseline <file>   Suppress findings listed in a previous JSON report\n\
         \x20 --min-score <n>     Minimum confidence score to report (default 50)\n\
         \x20 --no-color          Disable ANSI colors (NO_COLOR env also works)\n\
         \n\
         NOTES:\n\
         \x20 - Secrets are ALWAYS masked in every output. Nothing is uploaded.\n\
         \x20 - Add the comment marker '{ALLOW_MARKER}' on a line to allowlist it.\n\
         \x20 - Put path patterns in .darksecretsignore in the scan root to skip paths.\n\
         \x20 - Exit code is 1 when a high-confidence finding (score >= 80) exists.\n\
         \x20 - Only scan repos you own or are authorized to test.\n\
         \n\
         GitHub  : {GITHUB}\n\
         Telegram: {TELEGRAM}\n\
         Website : {WEBSITE}\n"
    )
}

// ---------------------------------------------------------------- finding
#[derive(Clone, Debug)]
struct Finding {
    rule_id: String,
    rule_name: String,
    file: String,
    line: usize,
    score: i32,
    masked: String,
    fingerprint: String,
    reasons: Vec<String>,
    commit: Option<String>,
    encoded: bool,
}
impl Finding {
    fn severity(&self) -> &'static str {
        if self.score >= 90 {
            "CRITICAL"
        } else if self.score >= 80 {
            "HIGH"
        } else if self.score >= 65 {
            "MEDIUM"
        } else {
            "LOW"
        }
    }
}

fn mask(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 6 {
        return "****".to_string();
    }
    let first: String = chars[..4].iter().collect();
    let last: String = chars[chars.len() - 2..].iter().collect();
    format!("{}****{}", first, last)
}

/// FNV-1a 64-bit hash, hex encoded. Used for baseline fingerprints.
fn fnv1a_hex(data: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:016x}", hash)
}

fn fingerprint(rule_id: &str, file: &str, masked: &str) -> String {
    fnv1a_hex(&format!("{}|{}|{}", rule_id, file, masked))
}

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let mut total = 0usize;
    for b in s.bytes() {
        counts[b as usize] += 1;
        total += 1;
    }
    let mut h = 0.0f64;
    for &n in counts.iter() {
        if n > 0 {
            let p = n as f64 / total as f64;
            h -= p * p.log2();
        }
    }
    h
}

/// Convert Bengali digits to ASCII digits so values written with them
/// still match the ASCII-oriented rules. Returns (normalized, changed).
fn normalize_bengali_digits(s: &str) -> (String, bool) {
    let mut changed = false;
    let out: String = s
        .chars()
        .map(|ch| match ch {
            '\u{09E6}'..='\u{09EF}' => {
                changed = true;
                char::from_digit(ch as u32 - 0x09E6, 10).unwrap_or(ch)
            }
            _ => ch,
        })
        .collect();
    (out, changed)
}

// ------------------------------------------------- placeholder / FP filter
const PLACEHOLDER_WORDS: &[&str] = &[
    "example", "placeholder", "dummy", "changeme", "change_me", "your_", "your-",
    "your ", "xxxx", "xxxxx", "sample", "fake", "demo", "todo", "insert_",
    "replace_", "replace-", "redacted", "notreal", "not_real", "lorem",
    "test123", "sandbox", "default_password",
    // Bengali placeholder words (input patterns only, never printed):
    "তোমার", "আপনার_কী", "এখানে_বসাও", "উদাহরণ",
];

// Weak-password words: only applied to generic/context rules, because
// structured tokens (Slack/Discord IDs) legitimately contain digit runs.
const WEAK_WORDS: &[&str] = &[
    "password123", "letmein", "admin123", "00000000", "11111111",
    "12345678", "abcdefgh", "qwerty",
];

fn is_weak_value(secret: &str) -> bool {
    let s = secret.to_lowercase();
    WEAK_WORDS.iter().any(|w| s.contains(w))
}

fn is_placeholder(secret: &str, line_lower: &str) -> bool {
    let s = secret.to_lowercase();
    if s.contains("****") {
        return true; // already-masked example value
    }
    if PLACEHOLDER_WORDS.iter().any(|w| s.contains(w)) {
        return true;
    }
    // References to environment variables / templates are not secrets.
    if s.starts_with("${") || s.starts_with("$(") || s.contains("process.env")
        || s.contains("os.environ") || s.contains("getenv") || s.starts_with("env(")
        || s.starts_with("{{") || s.starts_with("<%")
    {
        return true;
    }
    // All same character, or a short repeated pattern.
    let bytes = s.as_bytes();
    if bytes.len() >= 8 && bytes.iter().all(|&b| b == bytes[0]) {
        return true;
    }
    // Line itself says this is an example / sample.
    if (line_lower.contains("example") || line_lower.contains("sample")
        || line_lower.contains("placeholder") || line_lower.contains("dummy"))
        && !line_lower.contains("production")
    {
        return true;
    }
    false
}

// ------------------------------------------------------------ context words
// English context words that raise confidence when near a value.
const EN_CONTEXT: &[&str] = &[
    "password", "passwd", "secret", "api key", "api_key", "apikey", "token",
    "credential", "private key", "do not share", "don't share", "keep secret",
    "production", "live key", "authorization", "auth token",
];
// Bengali context words (input search patterns only, never printed).
const BN_CONTEXT: &[&str] = &[
    "পাসওয়ার্ড", "পাসওয়ার্ডটা", "গোপন", "টোকেন", "টোকেনটা", "চাবি",
    "শেয়ার করো না", "শেয়ার করবেন না", "কাউকে দিও না", "কাউকে দেবেন না",
    "গোপনীয়", "আমার পাসওয়ার্ড", "আসল পাসওয়ার্ড", "সিক্রেট",
];
// Banglish (Bengali written in English letters) context phrases.
const BANGLISH_CONTEXT: &[&str] = &[
    "amar password", "password ta", "passwordta", "secret key ta",
    "api key ta", "token ta", "share koro na", "share korben na",
    "kauke dio na", "kauke diben na", "gopon", "asol password",
    "amar secret", "amar token", "amar api key", "chabi ta",
];

#[derive(Default, Clone, Copy)]
struct ContextHits {
    english: bool,
    bengali: bool,
    banglish: bool,
}

fn context_hits(text_lower: &str, original: &str) -> ContextHits {
    ContextHits {
        english: EN_CONTEXT.iter().any(|w| text_lower.contains(w)),
        bengali: BN_CONTEXT.iter().any(|w| original.contains(w)),
        banglish: BANGLISH_CONTEXT.iter().any(|w| text_lower.contains(w)),
    }
}

// ------------------------------------------------------------------- rules
#[derive(Clone, Copy)]
struct RuleDef {
    id: &'static str,
    name: &'static str,
    pattern: &'static str,
    base: i32,
    /// Capture group index where the secret starts (0 = first group).
    secret_group: usize,
}

const fn rule(id: &'static str, name: &'static str, pattern: &'static str, base: i32) -> RuleDef {
    RuleDef { id, name, pattern, base, secret_group: 0 }
}
const fn rule_g(id: &'static str, name: &'static str, pattern: &'static str, base: i32, g: usize) -> RuleDef {
    RuleDef { id, name, pattern, base, secret_group: g }
}

// Assignment value: "quoted" | 'quoted' | unquoted  (3 capture groups)
macro_rules! assign {
    ($key:expr) => {
        concat!(
            "(?i)(?:", $key, ")[\"']?\\s*(?:=>|:|=)\\s*(?:\"([^\"]{6,200})\"|'([^']{6,200})'|([^\\s,;\\]\"']{6,200}))"
        )
    };
}

static RULES: &[RuleDef] = &[
    // --- cloud / platform tokens ---
    rule("aws-access-key", "AWS Access Key ID", r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b", 95),
    rule("aws-secret-key", "AWS Secret Access Key", assign!(r"aws[_-]?secret[_-]?(?:access[_-]?)?key"), 92),
    rule("azure-connection-string", "Azure Storage Connection String", r"(?i)AccountKey=([A-Za-z0-9+/=]{40,})", 92),
    rule("azure-client-secret", "Azure Client Secret", assign!(r"azure[^\n]{0,30}?(?:client[_-]?secret|secret)"), 85),
    rule("gcp-private-key", "GCP Service Account Private Key", r#""private_key"\s*:\s*"([^"]{20,})""#, 96),
    rule("gcp-private-key-id", "GCP Service Account Key ID", r#""private_key_id"\s*:\s*"([0-9a-f]{20,})""#, 88),
    rule("google-api-key", "Google API Key", r"\b(AIza[0-9A-Za-z\-_]{35})\b", 92),
    rule("google-oauth-client", "Google OAuth Client ID", r"\b([0-9]{6,}-[a-z0-9]{32}\.apps\.googleusercontent\.com)\b", 70),
    rule("firebase-secret", "Firebase Secret", assign!(r"firebase[^\n]{0,30}?(?:secret|database[_-]?secret|api[_-]?key)"), 85),
    rule("digitalocean-token", "DigitalOcean Token", r"\b(dop_v1_[a-f0-9]{64})\b", 95),
    rule("linode-token", "Linode Token", assign!(r"linode[^\n]{0,30}?(?:token|api[_-]?key)"), 85),
    rule("vultr-api-key", "Vultr API Key", assign!(r"vultr[^\n]{0,30}?(?:api[_-]?key|token)"), 85),
    rule("heroku-api-key", "Heroku API Key", r"\b(HRKU-[0-9a-fA-F\-]{36})\b", 92),
    rule("heroku-context", "Heroku API Key (context)", assign!(r"heroku[^\n]{0,30}?(?:api[_-]?key|token)"), 85),
    rule("cloudflare-token", "Cloudflare API Token (context)", assign!(r"cloudflare[^\n]{0,30}?(?:api[_-]?token|api[_-]?key|token)"), 85),
    rule("databricks-token", "Databricks Token", r"\b(dapi[0-9a-f]{32})\b", 92),
    rule("vault-token", "HashiCorp Vault Token", r"\b(hv[sb]\.[A-Za-z0-9\-_]{20,})\b", 92),
    // --- code hosting ---
    rule("github-pat", "GitHub Personal Access Token", r"\b(ghp_[A-Za-z0-9]{36,})\b", 96),
    rule("github-fine-grained-pat", "GitHub Fine-Grained PAT", r"\b(github_pat_[A-Za-z0-9_]{20,})\b", 96),
    rule("github-oauth-token", "GitHub OAuth/App Token", r"\b(gh[ousr]_[A-Za-z0-9]{36,})\b", 95),
    rule("gitlab-pat", "GitLab Personal Access Token", r"\b(glpat-[A-Za-z0-9\-_]{20,})\b", 95),
    rule("npm-token", "npm Access Token", r"\b(npm_[A-Za-z0-9]{36})\b", 95),
    rule("pypi-token", "PyPI Upload Token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{20,})\b", 95),
    rule("docker-hub-pat", "Docker Hub Access Token", r"\b(dckr_pat_[A-Za-z0-9\-_]{20,})\b", 95),
    // --- AI services ---
    rule("openai-api-key", "OpenAI API Key", r"\b(sk-proj-[A-Za-z0-9\-_]{20,})\b", 95),
    rule("openai-legacy-key", "OpenAI API Key (legacy)", r"\b(sk-[A-Za-z0-9]{48})\b", 93),
    rule("anthropic-api-key", "Anthropic API Key", r"\b(sk-ant-(?:api03|admin01)-[A-Za-z0-9\-_]{20,})\b", 95),
    rule("huggingface-token", "Hugging Face Token", r"\b(hf_[A-Za-z0-9]{34,})\b", 94),
    // --- payments ---
    rule("stripe-live-key", "Stripe Live Secret Key", r"\b(sk_live_[0-9a-zA-Z]{16,})\b", 96),
    rule("stripe-restricted-key", "Stripe Restricted Key", r"\b(rk_live_[0-9a-zA-Z]{16,})\b", 94),
    rule("square-token", "Square Access Token", r"\b(sq0(?:atp|csp)-[A-Za-z0-9\-_]{22,})\b", 94),
    rule("paypal-braintree-token", "PayPal/Braintree Access Token", r"\b(access_token\$production\$[A-Za-z0-9\-_$]{20,})\b", 94),
    rule("shopify-token", "Shopify Access Token", r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b", 94),
    // --- Bangladesh payment gateways (context rules) ---
    rule("bkash-credential", "bKash Credential", assign!(r"bkash[^\n]{0,40}?(?:app[_-]?secret|app[_-]?key|password|secret|token|merchant[_-]?password)"), 88),
    rule("nagad-credential", "Nagad Credential", assign!(r"nagad[^\n]{0,40}?(?:private[_-]?key|password|secret|merchant[_-]?id|api[_-]?key)"), 88),
    rule("sslcommerz-credential", "SSLCommerz Credential", assign!(r"sslcommerz[^\n]{0,40}?(?:store[_-]?passwd|store[_-]?password|store[_-]?id|api[_-]?key|secret)"), 88),
    rule("shurjopay-credential", "ShurjoPay Credential", assign!(r"shurjopay[^\n]{0,40}?(?:password|secret|api[_-]?key|token)"), 88),
    rule("portwallet-credential", "PortWallet Credential", assign!(r"portwallet[^\n]{0,40}?(?:api[_-]?key|secret|password|token)"), 88),
    // --- messaging / social ---
    rule("slack-token", "Slack Token", r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b", 94),
    rule("slack-webhook", "Slack Webhook URL", r"(https://hooks\.slack\.com/services/T[A-Za-z0-9/]{20,})", 90),
    rule("telegram-bot-token", "Telegram Bot Token", r"\b([0-9]{8,10}:AA[A-Za-z0-9\-_]{32,})\b", 95),
    rule("discord-webhook", "Discord Webhook URL", r"(https://(?:discord\.com|discordapp\.com)/api/webhooks/[0-9]+/[A-Za-z0-9\-_]{30,})", 92),
    rule("discord-bot-token", "Discord Bot Token", r"\b([MN][A-Za-z0-9]{23,}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27,})\b", 90),
    rule("facebook-access-token", "Facebook Access Token", r"\b(EAACEdEose0cBA[A-Za-z0-9]{20,})\b", 92),
    rule("twitter-bearer-token", "Twitter/X Bearer Token", r"(?i)(?:twitter|x\.com)[^\n]{0,40}?(AAAA[A-Za-z0-9%]{30,})", 88),
    rule("twitter-api-secret", "Twitter/X API Secret", assign!(r"(?:twitter|x)[^\n]{0,30}?(?:api[_-]?secret|consumer[_-]?secret|access[_-]?token[_-]?secret)"), 85),
    // --- email / comms services ---
    rule("sendgrid-api-key", "SendGrid API Key", r"\b(SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43})\b", 95),
    rule("mailgun-api-key", "Mailgun API Key", r"\b(key-[0-9a-f]{32})\b", 92),
    rule("mailchimp-api-key", "Mailchimp API Key", r"\b([0-9a-f]{32}-us[0-9]{1,2})\b", 90),
    rule("twilio-api-key", "Twilio API Key SID", r"\b(SK[0-9a-f]{32})\b", 88),
    rule("twilio-auth-token", "Twilio Auth Token (context)", assign!(r"twilio[^\n]{0,30}?(?:auth[_-]?token|api[_-]?secret)"), 85),
    // --- SaaS / dev services ---
    rule("sentry-dsn", "Sentry DSN", r"(https://[a-f0-9]{32}@[A-Za-z0-9.\-]*sentry\.io/[0-9]+)", 85),
    rule("supabase-service-key", "Supabase Service Key", r"\b(sbp_[a-f0-9]{40})\b", 94),
    rule("supabase-context", "Supabase Service Role Key (context)", assign!(r"supabase[^\n]{0,30}?(?:service[_-]?role|secret|api[_-]?key)"), 85),
    rule("planetscale-token", "PlanetScale Token", r"\b(pscale_(?:tkn|pw)_[A-Za-z0-9\-_]{20,})\b", 94),
    rule("grafana-token", "Grafana Service Account Token", r"\b(glsa_[A-Za-z0-9\-_]{20,})\b", 92),
    rule("linear-api-key", "Linear API Key", r"\b(lin_api_[A-Za-z0-9]{20,})\b", 92),
    rule("notion-token", "Notion Integration Token", r"\b((?:secret_|ntn_)[A-Za-z0-9]{40,})\b", 90),
    rule("airtable-token", "Airtable Personal Access Token", r"\b(pat[A-Za-z0-9]{14}\.[A-Za-z0-9\-_]{40,})\b", 90),
    rule("age-secret-key", "Age Encryption Secret Key", r"\b(AGE-SECRET-KEY-1[A-Z0-9]{50,})\b", 96),
    // --- keys / tokens generic formats ---
    rule("jwt", "JSON Web Token (JWT)", r"\b(eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)\b", 88),
    rule("bearer-token", "Authorization Bearer Token", r#"(?i)authorization["']?\s*[:=]\s*["']?bearer\s+([A-Za-z0-9\-_\.]{16,})"#, 88),
    rule("basic-auth-header", "Authorization Basic Credentials", r#"(?i)authorization["']?\s*[:=]\s*["']?basic\s+([A-Za-z0-9+/=]{12,})"#, 88),
    rule("basic-auth-url", "URL With Embedded Password", r"\b(https?://[^\s:/@]+:[^\s:/@]+@[^\s/]+)", 90),
    rule("database-url", "Database URL With Password", r"\b((?:mysql|postgres|postgresql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s:/@]+@[^\s]+)", 92),
    rule("crypto-private-key", "Crypto Wallet Private Key (context)", r"(?i)(?:private[_-]?key|wallet|ethereum|eth)[^\n]{0,40}?(0x[0-9a-fA-F]{64})\b", 90),
    // --- private key blocks ---
    rule("openssh-private-key", "OpenSSH Private Key", r"(-----BEGIN OPENSSH PRIVATE KEY-----)", 97), // dark-secret-scanner:allow
    rule("rsa-private-key", "RSA Private Key", r"(-----BEGIN RSA PRIVATE KEY-----)", 97), // dark-secret-scanner:allow
    rule("ec-private-key", "EC Private Key", r"(-----BEGIN EC PRIVATE KEY-----)", 97), // dark-secret-scanner:allow
    rule("dsa-private-key", "DSA Private Key", r"(-----BEGIN DSA PRIVATE KEY-----)", 97), // dark-secret-scanner:allow
    rule("pgp-private-key", "PGP Private Key Block", r"(-----BEGIN PGP PRIVATE KEY BLOCK-----)", 97), // dark-secret-scanner:allow
    rule("generic-private-key", "Private Key Block", r"(-----BEGIN PRIVATE KEY-----)", 96), // dark-secret-scanner:allow
    // --- CMS / framework ---
    rule("wordpress-db-password", "WordPress DB_PASSWORD", r#"(?i)define\(\s*['"]DB_PASSWORD['"]\s*,\s*['"]([^'"]{4,})['"]\s*\)"#, 92),
    rule("wordpress-salts", "WordPress Security Salt/Key", r#"(?i)define\(\s*['"](?:AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT)['"]\s*,\s*['"]([^'"]{8,})['"]\s*\)"#, 88),
    rule("laravel-app-key", "Laravel APP_KEY", r"(?i)APP_KEY\s*=\s*(base64:[A-Za-z0-9+/=]{20,})", 92),
    // --- hosting credentials ---
    rule("ftp-credential", "FTP Credential (context)", assign!(r"ftp[^\n]{0,30}?(?:password|passwd|user|username)"), 82),
    rule("cpanel-credential", "cPanel Credential (context)", assign!(r"cpanel[^\n]{0,30}?(?:password|passwd|user|username|token)"), 82),
    // --- generic assignments ---
    rule("generic-api-key", "Generic API Key Assignment", assign!(r"api[_-]?key|apikey|x-api-key"), 66),
    rule("generic-secret", "Generic Secret Assignment", assign!(r"client[_-]?secret|secret[_-]?key|app[_-]?secret|shared[_-]?secret|secret"), 66),
    rule("generic-token", "Generic Token Assignment", assign!(r"access[_-]?token|auth[_-]?token|refresh[_-]?token|session[_-]?token|token"), 64),
    rule("generic-password", "Generic Password Assignment", assign!(r"db[_-]?password|database[_-]?password|mail[_-]?password|password|passwd|pwd"), 68),
    rule_g("env-secret-assignment", ".env Secret Assignment", r"^([A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD)[A-Z0-9_]*)\s*=\s*([^\s]{6,})", 70, 2),
    // --- context-gated rules (special handling in scan_line) ---
    rule_g("bengali-context-secret", "Secret With Bengali Context", r#"(?:^|[\s{,;])([A-Za-z_][A-Za-z0-9_]{0,40})\s*(?:=>|:|=)\s*(?:"([^"]{8,200})"|'([^']{8,200})'|([^\s,;\]"']{8,200}))"#, 72, 2),
    rule_g("banglish-context-secret", "Secret With Banglish Context", r#"(?:^|[\s{,;])([A-Za-z_][A-Za-z0-9_]{0,40})\s*(?:=>|:|=)\s*(?:"([^"]{8,200})"|'([^']{8,200})'|([^\s,;\]"']{8,200}))"#, 72, 2),
    rule_g("english-context-secret", "Secret With English Context", r#"(?:^|[\s{,;])([A-Za-z_][A-Za-z0-9_]{0,40})\s*(?:=>|:|=)\s*(?:"([^"]{8,200})"|'([^']{8,200})'|([^\s,;\]"']{8,200}))"#, 60, 2),
    rule_g("high-entropy-assignment", "High-Entropy Value In Config", r#"(?:^|[\s{,;])([A-Za-z_][A-Za-z0-9_]{0,40})\s*(?:=>|:|=)\s*(?:"([^"]{20,200})"|'([^']{20,200})'|([^\s,;\]"']{20,200}))"#, 58, 2),
];

struct CompiledRule {
    def: &'static RuleDef,
    re: Regex,
}

fn compiled_rules() -> &'static Vec<CompiledRule> {
    static RULES_COMPILED: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES_COMPILED.get_or_init(|| {
        RULES
            .iter()
            .filter_map(|def| Regex::new(def.pattern).ok().map(|re| CompiledRule { def, re }))
            .collect()
    })
}

fn rule_count() -> usize {
    compiled_rules().len()
}

// ------------------------------------------------------------ encoded blobs
fn b64_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|&b| b != b'=').collect();
    if clean.len() < 16 || clean.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in &clean {
        let v = b64_value(b)? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    if input.len() < 32 || input.len() % 2 != 0 {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

fn percent_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut decoded_any = false;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                decoded_any = true;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    if decoded_any { Some(out) } else { None }
}

fn printable_utf8(bytes: &[u8]) -> Option<String> {
    let s = String::from_utf8(bytes.to_vec()).ok()?;
    if s.is_empty() {
        return None;
    }
    let printable = s.chars().filter(|c| !c.is_control() || *c == '\n' || *c == '\t').count();
    if printable * 100 / s.chars().count().max(1) >= 90 {
        Some(s)
    } else {
        None
    }
}

fn blob_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/=_%.\-]{24,}").unwrap())
}
fn token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9_\-+/=.!@#$%]{10,}").unwrap())
}

// --------------------------------------------------------------- scan logic
fn is_sensitive_file(file: &str) -> bool {
    let f = file.to_lowercase();
    let base = f.rsplit('/').next().unwrap_or(&f);
    base.starts_with(".env")
        || base.contains("config")
        || base.contains("credential")
        || base.contains("secret")
        || base.contains("settings")
        || base == "wp-config.php"
        || f.ends_with(".ini")
        || f.ends_with(".toml")
        || f.ends_with(".yaml")
        || f.ends_with(".yml")
        || f.ends_with(".properties")
}

fn secret_like(s: &str) -> bool {
    if s.len() < 8 || s.contains(char::is_whitespace) {
        return false;
    }
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    let has_alpha = s.chars().any(|c| c.is_ascii_alphabetic());
    let has_symbol = s.chars().any(|c| !c.is_ascii_alphanumeric());
    ((has_digit && has_alpha) || (has_symbol && has_alpha) || s.len() >= 20)
        && entropy(s) >= 2.4
}

/// Stronger gate for context-only rules: real secret values, not code.
fn secret_like_strong(s: &str) -> bool {
    if s.len() < 10 || s.contains(char::is_whitespace) {
        return false;
    }
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    let has_alpha = s.chars().any(|c| c.is_ascii_alphabetic());
    let has_upper = s.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = s.chars().any(|c| c.is_ascii_lowercase());
    let has_symbol = s.chars().any(|c| !c.is_ascii_alphanumeric());
    secret_like(s)
        && ((has_digit && has_alpha) || (has_upper && has_lower && has_symbol && s.len() >= 12))
        && entropy(s) >= 3.0
}

/// Unquoted values that look like source code (function calls, type
/// annotations, paths) rather than secret values.
fn value_is_code_like(secret: &str, line: &str, file: &str) -> bool {
    if is_sensitive_file(file) {
        return false;
    }
    let quoted = line.contains(&format!("\"{}\"", secret))
        || line.contains(&format!("'{}'", secret));
    if quoted {
        return false;
    }
    matches!(secret, "None" | "null" | "true" | "false" | "undefined" | "nil")
        || secret.contains(|c| matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'))
        || secret.contains("::")
        || secret.starts_with('&')
        || secret.starts_with('*')
        || secret.ends_with(';')
}

const BENIGN_VARS: &[&str] = &[
    "message", "text", "title", "description", "name", "label", "url", "path",
    "file", "host", "version", "hash", "checksum", "uuid", "etag", "integrity",
    "public_key", "username", "email", "id", "type", "status", "mode",
];

fn score_finding(
    base: i32,
    secret: &str,
    hits: ContextHits,
    file: &str,
    encoded_kind: Option<&str>,
    rule_name: &str,
) -> (i32, Vec<String>) {
    let mut score = base;
    let mut reasons = vec![format!("matched {} pattern", rule_name)];
    let ent = entropy(secret);
    if secret.len() >= 12 {
        if ent > 4.2 {
            score += 8;
            reasons.push(format!("high entropy ({:.1})", ent));
        } else if ent > 3.6 {
            score += 4;
            reasons.push(format!("medium entropy ({:.1})", ent));
        } else if ent < 2.2 {
            score -= 20;
            reasons.push(format!("low entropy ({:.1})", ent));
        } else if ent < 3.0 {
            score -= 8;
        }
    }
    if hits.bengali {
        score += 14;
        reasons.push("Bengali secret-context words nearby".to_string());
    }
    if hits.banglish {
        score += 14;
        reasons.push("Banglish secret-context words nearby".to_string());
    }
    if hits.english {
        score += 6;
        reasons.push("English secret-context words nearby".to_string());
    }
    if is_sensitive_file(file) {
        score += 8;
        reasons.push("sensitive file type (.env/config)".to_string());
    }
    if secret.len() >= 32 {
        score += 4;
        reasons.push("long secret value".to_string());
    }
    if let Some(kind) = encoded_kind {
        score += 4;
        reasons.push(format!("found inside {}-encoded value", kind));
    }
    (score.clamp(0, 100), reasons)
}

fn make_finding(
    def: &RuleDef,
    secret: &str,
    file: &str,
    line: usize,
    hits: ContextHits,
    commit: &Option<String>,
    encoded_kind: Option<&str>,
) -> Finding {
    let (score, reasons) = score_finding(def.base, secret, hits, file, encoded_kind, def.name);
    let masked = mask(secret);
    Finding {
        rule_id: def.id.to_string(),
        rule_name: def.name.to_string(),
        file: file.to_string(),
        line,
        score,
        fingerprint: fingerprint(def.id, file, &masked),
        masked,
        reasons,
        commit: commit.clone(),
        encoded: encoded_kind.is_some(),
    }
}

fn dedupe(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for f in findings {
        if let Some(existing) = out
            .iter_mut()
            .find(|e| e.masked == f.masked && e.file == f.file && e.line == f.line)
        {
            if f.score > existing.score {
                *existing = f;
            }
        } else {
            out.push(f);
        }
    }
    out
}

fn rule_by_id(id: &str) -> Option<&'static RuleDef> {
    RULES.iter().find(|r| r.id == id)
}

/// Scan one line (with neighbouring lines as context). This is the core
/// engine: regex rules + context proximity + encoded-blob rescan + scoring.
fn scan_line(
    raw_line: &str,
    prev_line: &str,
    next_line: &str,
    file: &str,
    lineno: usize,
    commit: &Option<String>,
    depth: usize,
    encoded_kind: Option<&str>,
) -> Vec<Finding> {
    if raw_line.contains(ALLOW_MARKER) || raw_line.contains("gitleaks:allow") {
        return Vec::new();
    }
    let (line, bn_digits) = normalize_bengali_digits(raw_line);
    let context_original = format!("{}\n{}\n{}", prev_line, raw_line, next_line);
    let context_lower = context_original.to_lowercase();
    let line_lower = line.to_lowercase();
    let hits = context_hits(&context_lower, &context_original);
    let prev_lower = prev_line.to_lowercase();
    let prev_hits = context_hits(&prev_lower, prev_line);
    let gate_original = format!("{}\n{}", prev_line, raw_line);
    let gate_hits = context_hits(&gate_original.to_lowercase(), &gate_original);

    let mut findings: Vec<Finding> = Vec::new();
    let mut encoded_blobs: HashSet<String> = HashSet::new();

    // --- encoded secret rescan (base64 / hex / URL-encoded), 2 levels ---
    if depth < 2 {
        let mut seen: HashSet<String> = HashSet::new();
        for m in blob_regex().find_iter(&line) {
            let blob = m.as_str().trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == '.');
            if blob.len() < 24 || !seen.insert(blob.to_string()) {
                continue;
            }
            let mut attempts: Vec<(&str, Option<Vec<u8>>)> = Vec::new();
            if blob.contains('%') {
                attempts.push(("url", percent_decode(blob)));
            }
            if blob.chars().all(|c| c.is_ascii_hexdigit()) && blob.len() % 2 == 0 {
                attempts.push(("hex", hex_decode(blob)));
            }
            attempts.push(("base64", base64_decode(blob)));
            for (kind, decoded) in attempts {
                if let Some(bytes) = decoded {
                    if let Some(text) = printable_utf8(&bytes) {
                        if text == line {
                            continue;
                        }
                        for decoded_line in text.lines() {
                            let sub = scan_line(
                                decoded_line, raw_line, "", file, lineno, commit,
                                depth + 1, Some(kind),
                            );
                            if !sub.is_empty() {
                                encoded_blobs.insert(blob.to_string());
                                findings.extend(sub);
                            }
                        }
                    }
                }
            }
        }
    }

    // --- regex rules ---
    for compiled in compiled_rules() {
        let def = compiled.def;
        for caps in compiled.re.captures_iter(&line) {
            let start = if def.secret_group == 0 { 1 } else { def.secret_group };
            let mut secret: Option<String> = None;
            for i in start..caps.len() {
                if let Some(g) = caps.get(i) {
                    secret = Some(g.as_str().trim().trim_matches(|c| c == '"' || c == '\'').to_string());
                    break;
                }
            }
            let secret = match secret {
                Some(s) if s.len() >= 4 => s,
                _ => continue,
            };
            if is_placeholder(&secret, &line_lower) {
                continue;
            }
            if is_weak_value(&secret)
                && (def.id.starts_with("generic-")
                    || def.id.ends_with("-context-secret")
                    || def.id.ends_with("-credential")
                    || def.id == "env-secret-assignment"
                    || def.id == "high-entropy-assignment")
            {
                continue;
            }
            if value_is_code_like(&secret, &line, file)
                && (def.id.starts_with("generic-")
                    || def.id.ends_with("-context-secret")
                    || def.id.ends_with("-credential")
                    || def.id == "env-secret-assignment"
                    || def.id == "high-entropy-assignment"
                    || def.id == "ftp-credential"
                    || def.id == "cpanel-credential")
            {
                continue;
            }
            // Sentence-like quoted values are not secrets.
            if secret.contains(' ')
                && secret.split_whitespace().count() > 3
                && secret.chars().all(|c| c.is_ascii_alphabetic() || c == ' ')
            {
                continue;
            }
            // The encoded blob itself is not reported again as a generic hit.
            if encoded_blobs.contains(&secret)
                && (def.id.starts_with("generic-")
                    || def.id.ends_with("-context-secret")
                    || def.id == "env-secret-assignment"
                    || def.id == "high-entropy-assignment")
            {
                continue;
            }
            // Context-gated rules.
            if def.id.ends_with("-context-secret") && secret.starts_with("//") {
                continue; // URL, not an assignment value
            }
            let var_name = caps.get(1).map(|g| g.as_str().to_lowercase()).unwrap_or_default();
            match def.id {
                "bengali-context-secret" => {
                    if !gate_hits.bengali || BENIGN_VARS.contains(&var_name.as_str())
                        || !secret_like_strong(&secret) {
                        continue;
                    }
                }
                "banglish-context-secret" => {
                    if !gate_hits.banglish || BENIGN_VARS.contains(&var_name.as_str())
                        || !secret_like_strong(&secret) {
                        continue;
                    }
                }
                "english-context-secret" => {
                    let comment_context = (line.contains("//") || line.contains('#'))
                        && hits.english;
                    if !(prev_hits.english || comment_context)
                        || BENIGN_VARS.contains(&var_name.as_str())
                        || !secret_like_strong(&secret) {
                        continue;
                    }
                }
                "high-entropy-assignment" => {
                    if !is_sensitive_file(file)
                        || entropy(&secret) < 4.3
                        || BENIGN_VARS.contains(&var_name.as_str())
                        || var_name.contains("hash")
                        || var_name.contains("checksum")
                        || var_name.contains("uuid")
                        || var_name.contains("integrity")
                        || var_name.contains("etag") {
                        continue;
                    }
                }
                _ => {}
            }
            let mut finding = make_finding(def, &secret, file, lineno, hits, commit, encoded_kind);
            if bn_digits {
                finding.reasons.push("Bengali digits normalized".to_string());
            }
            findings.push(finding);
        }
    }

    // --- Bangladesh gateway by filename context (e.g. bkash.php) ---
    let file_lower = file.to_lowercase();
    let bd_by_file: Option<&str> = if file_lower.contains("bkash") {
        Some("bkash-credential")
    } else if file_lower.contains("nagad") {
        Some("nagad-credential")
    } else if file_lower.contains("sslcommerz") {
        Some("sslcommerz-credential")
    } else if file_lower.contains("shurjopay") {
        Some("shurjopay-credential")
    } else if file_lower.contains("portwallet") {
        Some("portwallet-credential")
    } else {
        None
    };
    if let Some(bd_id) = bd_by_file {
        if let Some(def) = rule_by_id(bd_id) {
            if let Some(compiled) = compiled_rules().iter().find(|c| c.def.id == "english-context-secret") {
                for caps in compiled.re.captures_iter(&line) {
                    let var_name = caps.get(1).map(|g| g.as_str().to_lowercase()).unwrap_or_default();
                    let secretish = ["secret", "key", "password", "passwd", "token", "store_id", "merchant", "private"]
                        .iter().any(|k| var_name.contains(k));
                    if !secretish {
                        continue;
                    }
                    for i in 2..caps.len() {
                        if let Some(g) = caps.get(i) {
                            let secret = g.as_str().trim().to_string();
                            if secret.len() >= 6 && !is_placeholder(&secret, &line_lower) {
                                findings.push(make_finding(def, &secret, file, lineno, hits, commit, encoded_kind));
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    // --- Bengali/Banglish comment token extraction ---
    // Catches:  // <bengali secret words>: <token>   (no variable name)
    // and bare token values sitting under a Bengali/Banglish comment.
    if gate_hits.bengali || gate_hits.banglish {
        let def_id = if gate_hits.bengali { "bengali-context-secret" } else { "banglish-context-secret" };
        if let Some(def) = rule_by_id(def_id) {
            for m in token_regex().find_iter(&line) {
                let tok = m.as_str().trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ';');
                if tok.len() < 10 || !secret_like_strong(tok) || is_placeholder(tok, &line_lower) {
                    continue;
                }
                // Skip plain English words from the comment itself.
                if tok.chars().all(|c| c.is_ascii_alphabetic()) {
                    continue;
                }
                findings.push(make_finding(def, tok, file, lineno, hits, commit, encoded_kind));
            }
        }
    }

    dedupe(findings)
}

fn scan_text(text: &str, file: &str, commit: &Option<String>) -> Vec<Finding> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for i in 0..lines.len() {
        let prev = if i > 0 { lines[i - 1] } else { "" };
        let next = if i + 1 < lines.len() { lines[i + 1] } else { "" };
        out.extend(scan_line(lines[i], prev, next, file, i + 1, commit, 0, None));
    }
    out
}

// ------------------------------------------------------------- file walking
const SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "target", "vendor", ".idea", "__pycache__",
    "dist", "build", ".next", "coverage", ".venv", "venv",
];
const SKIP_FILES: &[&str] = &[
    "package-lock.json", "yarn.lock", "Cargo.lock", "composer.lock",
    "pnpm-lock.yaml", "poetry.lock", "Gemfile.lock",
];
const BINARY_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "pdf", "zip", "tar", "gz",
    "exe", "dll", "so", "dylib", "bin", "mp3", "mp4", "mov", "woff", "woff2",
    "ttf", "otf", "class", "jar", "apk", "db", "sqlite",
];
const TEXT_EXTS: &[&str] = &[
    "php", "js", "ts", "jsx", "tsx", "py", "rb", "go", "rs", "java", "c",
    "cpp", "h", "cs", "sh", "bash", "zsh", "json", "yml", "yaml", "toml",
    "ini", "cfg", "conf", "xml", "txt", "md", "env", "properties", "gradle",
    "tf", "tfvars", "sql", "html", "htm", "css", "scss", "vue", "pl", "lua",
    "swift", "kt", "scala", "ex", "exs", "erl", "hs", "ml", "r", "jl",
    "pem", "key", "ppk", "ovpn", "netrc", "npmrc", "pypirc",
];

fn glob_match(pattern: &str, text: &str) -> bool {
    // Simple fnmatch: '*' matches any run, '?' matches one char.
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            dp[i][j] = match p[i - 1] {
                '*' => dp[i - 1][j] || dp[i][j - 1],
                '?' => dp[i - 1][j - 1],
                c => c == t[j - 1] && dp[i - 1][j - 1],
            };
        }
    }
    dp[p.len()][t.len()]
}

fn ignored(rel_path: &str, patterns: &[String]) -> bool {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    patterns.iter().any(|pat| {
        if pat.contains('*') || pat.contains('?') {
            glob_match(pat, rel_path) || glob_match(pat, base)
        } else {
            rel_path.contains(pat.as_str())
        }
    })
}

fn load_ignore_patterns(root: &Path) -> Vec<String> {
    let file = root.join(".darksecretsignore");
    match fs::read_to_string(&file) {
        Ok(content) => content
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn is_scannable(path: &Path) -> bool {
    let base = path.file_name().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
    if SKIP_FILES.contains(&base.as_str()) || base.ends_with(".min.js") {
        return false;
    }
    if base.starts_with(".env") {
        return true;
    }
    match path.extension().map(|e| e.to_string_lossy().to_lowercase()) {
        Some(ext) => {
            if BINARY_EXTS.contains(&ext.as_str()) {
                false
            } else {
                TEXT_EXTS.contains(&ext.as_str())
            }
        }
        None => true, // Dockerfile, credentials, config, Makefile, ...
    }
}

fn collect_files(root: &Path, patterns: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if root.is_file() {
        if is_scannable(root) {
            out.push(root.to_path_buf());
        }
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push(path);
                }
            } else if path.is_file() && is_scannable(&path) {
                if let Ok(meta) = entry.metadata() {
                    if meta.len() > MAX_FILE_BYTES {
                        continue;
                    }
                }
                let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
                if !ignored(&rel, patterns) {
                    out.push(path);
                }
            }
        }
    }
    out.sort();
    out
}

struct ScanStats {
    files: usize,
    lines: usize,
}

/// Parallel folder scan using std threads.
fn scan_folder(root: &Path) -> (Vec<Finding>, ScanStats) {
    let patterns = if root.is_dir() { load_ignore_patterns(root) } else { Vec::new() };
    let files = collect_files(root, &patterns);
    let total_files = files.len();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let chunk_size = (total_files / threads).max(1);
    let root_buf = root.to_path_buf();

    let results: Vec<(Vec<Finding>, usize)> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in files.chunks(chunk_size) {
            let root_ref = &root_buf;
            handles.push(scope.spawn(move || {
                let mut findings = Vec::new();
                let mut lines = 0usize;
                for path in chunk {
                    let bytes = match fs::read(path) {
                        Ok(b) => b,
                        Err(_) => continue,
                    };
                    if bytes.iter().take(8192).any(|&b| b == 0) {
                        continue; // binary
                    }
                    let text = String::from_utf8_lossy(&bytes);
                    lines += text.lines().count();
                    let rel = if root_ref.is_file() {
                        path.file_name().map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| path.to_string_lossy().to_string())
                    } else {
                        path.strip_prefix(root_ref).unwrap_or(path)
                            .to_string_lossy().replace('\\', "/")
                    };
                    findings.extend(scan_text(&text, &rel, &None));
                }
                (findings, lines)
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });

    let mut findings = Vec::new();
    let mut lines = 0usize;
    for (f, l) in results {
        findings.extend(f);
        lines += l;
    }
    (findings, ScanStats { files: total_files, lines })
}

// ---------------------------------------------------------------- git modes
fn parse_git_diff(diff: &str, commit_label: Option<String>) -> Vec<Finding> {
    #[derive(Clone)]
    struct AddedLine {
        commit: Option<String>,
        file: String,
        lineno: usize,
        text: String,
    }
    let mut added: Vec<AddedLine> = Vec::new();
    let mut current_commit: Option<String> = commit_label.clone();
    let mut current_file = String::new();
    let mut new_lineno: usize = 0;

    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("commit ") {
            current_commit = Some(rest.trim().chars().take(12).collect());
        } else if line.starts_with("diff --git ") {
            // diff --git a/path b/path
            if let Some(bpos) = line.rfind(" b/") {
                current_file = line[bpos + 3..].trim().to_string();
            }
        } else if line.starts_with("@@") {
            // @@ -a,b +c,d @@
            if let Some(plus) = line.find('+') {
                let rest = &line[plus + 1..];
                let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                new_lineno = num.parse().unwrap_or(1);
            }
        } else if line.starts_with('+') && !line.starts_with("+++") {
            added.push(AddedLine {
                commit: current_commit.clone(),
                file: current_file.clone(),
                lineno: new_lineno,
                text: line[1..].to_string(),
            });
            new_lineno += 1;
        } else if !line.starts_with('-') && !line.starts_with('\\') {
            // context line (only present when -U > 0; we use -U0)
            if new_lineno > 0 {
                new_lineno += 1;
            }
        }
    }

    let mut findings = Vec::new();
    for i in 0..added.len() {
        let prev = if i > 0 && added[i - 1].commit == added[i].commit && added[i - 1].file == added[i].file {
            added[i - 1].text.as_str()
        } else {
            ""
        };
        let next = if i + 1 < added.len() && added[i + 1].commit == added[i].commit && added[i + 1].file == added[i].file {
            added[i + 1].text.as_str()
        } else {
            ""
        };
        findings.extend(scan_line(
            &added[i].text, prev, next, &added[i].file, added[i].lineno,
            &added[i].commit, 0, None,
        ));
    }
    findings
}

fn run_git(args: &[&str], dir: &Path) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git: {}", e))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn scan_history(path: &Path) -> Result<Vec<Finding>, String> {
    let diff = run_git(&["log", "-p", "-U0", "--all", "--no-color"], path)?;
    Ok(parse_git_diff(&diff, None))
}

fn scan_staged(path: &Path) -> Result<Vec<Finding>, String> {
    let diff = run_git(&["diff", "--cached", "-U0", "--no-color"], path)?;
    Ok(parse_git_diff(&diff, Some("staged".to_string())))
}

fn is_url(s: &str) -> bool {
    s.starts_with("https://") || s.starts_with("http://") || s.starts_with("git@")
        || s.starts_with("file://")
}

fn scan_url(url: &str) -> Result<(Vec<Finding>, ScanStats), String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let dir = env::temp_dir().join(format!("dark-secret-scanner-{}-{}", process::id(), stamp));
    let clone = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["clone", "--quiet", url])
        .arg(&dir)
        .output()
        .map_err(|e| format!("failed to run git clone: {}", e))?;
    if !clone.status.success() {
        let _ = fs::remove_dir_all(&dir);
        return Err(format!(
            "git clone failed: {}",
            String::from_utf8_lossy(&clone.stderr).trim()
        ));
    }
    let (mut findings, stats) = scan_folder(&dir);
    // Also scan history so deleted secrets in the repo are caught.
    if let Ok(history) = scan_history(&dir) {
        findings.extend(history);
    }
    let _ = fs::remove_dir_all(&dir);
    Ok((dedupe_global(findings), stats))
}

/// Dedupe across folder + history: same rule + masked secret + file.
fn dedupe_global(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for f in findings {
        if let Some(existing) = out.iter_mut().find(|e| {
            e.rule_id == f.rule_id && e.masked == f.masked && e.file == f.file
        }) {
            if f.score > existing.score {
                *existing = f;
            }
        } else {
            out.push(f);
        }
    }
    out
}

// ------------------------------------------------------------------ reports
fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn write_json_report(findings: &[Finding], stats: &ScanStats, elapsed_ms: u128, path: &Path) -> io::Result<()> {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"tool\": \"DARK SECRET SCANNER\",\n  \"version\": \"{}\",\n  \"author\": \"{}\",\n",
        VERSION, AUTHOR
    ));
    out.push_str(&format!(
        "  \"summary\": {{\"findings\": {}, \"files_scanned\": {}, \"lines_scanned\": {}, \"scan_time_ms\": {}, \"rules\": {}}},\n",
        findings.len(), stats.files, stats.lines, elapsed_ms, rule_count()
    ));
    out.push_str("  \"findings\": [\n");
    for (i, f) in findings.iter().enumerate() {
        let reasons: Vec<String> = f.reasons.iter().map(|r| format!("\"{}\"", json_escape(r))).collect();
        let commit = match &f.commit {
            Some(c) => format!("\"{}\"", json_escape(c)),
            None => "null".to_string(),
        };
        out.push_str(&format!(
            "    {{\"rule_id\": \"{}\", \"rule_name\": \"{}\", \"file\": \"{}\", \"line\": {}, \"score\": {}, \"severity\": \"{}\", \"masked_secret\": \"{}\", \"fingerprint\": \"{}\", \"encoded\": {}, \"commit\": {}, \"reasons\": [{}]}}{}\n",
            json_escape(&f.rule_id), json_escape(&f.rule_name), json_escape(&f.file),
            f.line, f.score, f.severity(), json_escape(&f.masked), f.fingerprint,
            f.encoded, commit, reasons.join(", "),
            if i + 1 < findings.len() { "," } else { "" }
        ));
    }
    out.push_str("  ]\n}\n");
    fs::write(path, out)
}

fn write_sarif_report(findings: &[Finding], path: &Path) -> io::Result<()> {
    let mut rule_ids: Vec<&str> = Vec::new();
    for f in findings {
        if !rule_ids.contains(&f.rule_id.as_str()) {
            rule_ids.push(f.rule_id.as_str());
        }
    }
    let mut out = String::new();
    out.push_str("{\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"version\": \"2.1.0\",\n  \"runs\": [{\n");
    out.push_str(&format!(
        "    \"tool\": {{\"driver\": {{\"name\": \"DARK SECRET SCANNER\", \"version\": \"{}\", \"informationUri\": \"{}\", \"rules\": [",
        VERSION, WEBSITE
    ));
    for (i, id) in rule_ids.iter().enumerate() {
        let name = rule_by_id(id).map(|r| r.name).unwrap_or(id);
        out.push_str(&format!(
            "{{\"id\": \"{}\", \"name\": \"{}\", \"shortDescription\": {{\"text\": \"{}\"}}}}{}",
            json_escape(id), json_escape(name), json_escape(name),
            if i + 1 < rule_ids.len() { ", " } else { "" }
        ));
    }
    out.push_str("]}},\n    \"results\": [\n");
    for (i, f) in findings.iter().enumerate() {
        let level = if f.score >= 80 { "error" } else if f.score >= 65 { "warning" } else { "note" };
        out.push_str(&format!(
            "      {{\"ruleId\": \"{}\", \"level\": \"{}\", \"message\": {{\"text\": \"{} found (masked: {}, score {}/100)\"}}, \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": \"{}\"}}, \"region\": {{\"startLine\": {}}}}}}}], \"properties\": {{\"score\": {}, \"fingerprint\": \"{}\", \"masked_secret\": \"{}\"}}}}{}\n",
            json_escape(&f.rule_id), level, json_escape(&f.rule_name),
            json_escape(&f.masked), f.score, json_escape(&f.file), f.line,
            f.score, f.fingerprint, json_escape(&f.masked),
            if i + 1 < findings.len() { "," } else { "" }
        ));
    }
    out.push_str("    ]\n  }]\n}\n");
    fs::write(path, out)
}

fn write_html_report(findings: &[Finding], stats: &ScanStats, elapsed_ms: u128, path: &Path) -> io::Result<()> {
    let mut rows = String::new();
    for f in findings {
        let color = match f.severity() {
            "CRITICAL" => "#ff2b2b",
            "HIGH" => "#ff7b2b",
            "MEDIUM" => "#ffd02b",
            _ => "#9be15d",
        };
        rows.push_str(&format!(
            "<tr><td style=\"color:{}\"><b>{}</b><br>{}/100</td><td>{}<br><small>{}</small></td><td>{}:{}</td><td><code>{}</code></td><td><small>{}</small></td></tr>\n",
            color, f.severity(), f.score, html_escape(&f.rule_name),
            html_escape(&f.rule_id), html_escape(&f.file), f.line,
            html_escape(&f.masked), html_escape(&f.reasons.join("; "))
        ));
    }
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n\
         <title>DARK SECRET SCANNER Report</title>\n\
         <style>body{{background:#0a0a0f;color:#e6e6e6;font-family:monospace;margin:24px}}\
         h1{{color:#ff2b2b}}table{{border-collapse:collapse;width:100%}}\
         td,th{{border:1px solid #333;padding:8px;text-align:left;vertical-align:top}}\
         code{{color:#ffd02b}}small{{color:#9aa0a6}}</style></head><body>\n\
         <h1>DARK SECRET SCANNER v{}</h1>\n\
         <p>Author: {} | Findings: {} | Files scanned: {} | Lines: {} | Scan time: {} ms | Rules: {}</p>\n\
         <p>All secrets are masked. Rotate any real secret found here immediately.</p>\n\
         <table><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Masked Secret</th><th>Why</th></tr>\n{}\
         </table></body></html>\n",
        VERSION, AUTHOR, findings.len(), stats.files, stats.lines, elapsed_ms,
        rule_count(), rows
    );
    fs::write(path, html)
}

fn load_baseline(path: &Path) -> Result<HashSet<String>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("cannot read baseline {}: {}", path.display(), e))?;
    let re = Regex::new(r#""fingerprint"\s*:\s*"([0-9a-f]+)""#).unwrap();
    Ok(re.captures_iter(&content).map(|c| c[1].to_string()).collect())
}

// ---------------------------------------------------------------------- CLI
#[derive(Default)]
struct Options {
    min_score: i32,
    json: Option<PathBuf>,
    sarif: Option<PathBuf>,
    html: Option<PathBuf>,
    baseline: Option<PathBuf>,
    no_color: bool,
    staged: bool,
}

fn parse_options(args: &[String]) -> Result<(Option<String>, Options), String> {
    let mut opts = Options { min_score: 50, ..Default::default() };
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => { i += 1; opts.json = Some(PathBuf::from(args.get(i).ok_or("--json needs a file")?)); }
            "--sarif" => { i += 1; opts.sarif = Some(PathBuf::from(args.get(i).ok_or("--sarif needs a file")?)); }
            "--html" => { i += 1; opts.html = Some(PathBuf::from(args.get(i).ok_or("--html needs a file")?)); }
            "--baseline" => { i += 1; opts.baseline = Some(PathBuf::from(args.get(i).ok_or("--baseline needs a file")?)); }
            "--min-score" => {
                i += 1;
                opts.min_score = args.get(i).ok_or("--min-score needs a number")?
                    .parse().map_err(|_| "--min-score must be a number 0-100")?;
            }
            "--no-color" => opts.no_color = true,
            "--staged" => opts.staged = true,
            other if other.starts_with("--") => return Err(format!("unknown option: {}", other)),
            other => {
                if target.is_some() {
                    return Err(format!("unexpected extra argument: {}", other));
                }
                target = Some(other.to_string());
            }
        }
        i += 1;
    }
    Ok((target, opts))
}

fn print_findings(findings: &[Finding], stats: &ScanStats, elapsed_ms: u128, c: &Colors) {
    if findings.is_empty() {
        println!("{}", c.green("No secrets found. Clean scan."));
    }
    for f in findings {
        let sev = format!("[{} {}]", f.severity(), f.score);
        let sev_colored = if f.score >= 80 {
            c.red(&sev)
        } else if f.score >= 65 {
            c.yellow(&sev)
        } else {
            c.green(&sev)
        };
        println!("{} {}", sev_colored, c.bold(&f.rule_name));
        println!("  {} {}:{}", c.cyan("File  :"), f.file, f.line);
        println!("  {} {}", c.cyan("Secret:"), c.yellow(&f.masked));
        if let Some(commit) = &f.commit {
            println!("  {} {}", c.cyan("Commit:"), commit);
        }
        println!("  {} {}", c.cyan("Why   :"), f.reasons.join("; "));
    }
    let critical = findings.iter().filter(|f| f.severity() == "CRITICAL").count();
    let high = findings.iter().filter(|f| f.severity() == "HIGH").count();
    let medium = findings.iter().filter(|f| f.severity() == "MEDIUM").count();
    let low = findings.iter().filter(|f| f.severity() == "LOW").count();
    let border = format!("+{}+", "-".repeat(44));
    println!("{}", c.red(&border));
    println!(" {}: {}", c.cyan("Findings"), findings.len());
    println!(
        " {}: {} critical, {} high, {} medium, {} low",
        c.cyan("Severity"), critical, high, medium, low
    );
    println!(
        " {}: {} files, {} lines, {} rules",
        c.cyan("Scanned "), stats.files, stats.lines, rule_count()
    );
    println!(" {}: {} ms", c.cyan("Time    "), elapsed_ms);
    println!("{}", c.red(&border));
    if !findings.is_empty() {
        println!("Rotate any real secret above immediately. Deleting it from");
        println!("the file is not enough if it was ever committed to git.");
    }
}

fn run_scan(mode: &str, target: Option<String>, opts: &Options) -> i32 {
    let colors = Colors::new(opts.no_color);
    print!("{}", banner(&colors));
    let start = Instant::now();

    let result: Result<(Vec<Finding>, ScanStats), String> = if opts.staged {
        let path = target.clone().unwrap_or_else(|| ".".to_string());
        scan_staged(Path::new(&path)).map(|f| (f, ScanStats { files: 0, lines: 0 }))
    } else {
        match (mode, target.clone()) {
            ("history", Some(t)) => {
                scan_history(Path::new(&t)).map(|f| (f, ScanStats { files: 0, lines: 0 }))
            }
            ("history", None) => Err("history needs a repo path".to_string()),
            (_, Some(t)) if is_url(&t) => {
                println!("Cloning {} ...", t);
                scan_url(&t)
            }
            (_, Some(t)) => {
                let path = Path::new(&t);
                if !path.exists() {
                    Err(format!("path does not exist: {}", t))
                } else {
                    Ok(scan_folder(path))
                }
            }
            (_, None) => Err("scan needs a folder path or GitHub repo URL".to_string()),
        }
    };

    let (mut findings, stats) = match result {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 2;
        }
    };

    findings.retain(|f| f.score >= opts.min_score);
    if let Some(baseline_path) = &opts.baseline {
        match load_baseline(baseline_path) {
            Ok(known) => {
                let before = findings.len();
                findings.retain(|f| !known.contains(&f.fingerprint));
                println!("Baseline: suppressed {} known finding(s).", before - findings.len());
            }
            Err(e) => {
                eprintln!("Error: {}", e);
                return 2;
            }
        }
    }
    findings = dedupe_global(findings);
    findings.sort_by(|a, b| {
        b.score.cmp(&a.score)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let elapsed_ms = start.elapsed().as_millis();
    print_findings(&findings, &stats, elapsed_ms, &colors);

    let mut report_error = false;
    if let Some(path) = &opts.json {
        match write_json_report(&findings, &stats, elapsed_ms, path) {
            Ok(()) => println!("JSON report : {}", path.display()),
            Err(e) => { eprintln!("Error writing JSON report: {}", e); report_error = true; }
        }
    }
    if let Some(path) = &opts.sarif {
        match write_sarif_report(&findings, path) {
            Ok(()) => println!("SARIF report: {}", path.display()),
            Err(e) => { eprintln!("Error writing SARIF report: {}", e); report_error = true; }
        }
    }
    if let Some(path) = &opts.html {
        match write_html_report(&findings, &stats, elapsed_ms, path) {
            Ok(()) => println!("HTML report : {}", path.display()),
            Err(e) => { eprintln!("Error writing HTML report: {}", e); report_error = true; }
        }
    }
    if report_error {
        return 2;
    }
    if findings.iter().any(|f| f.score >= 80) {
        1
    } else {
        0
    }
}

fn install_hook(target: Option<String>) -> i32 {
    let path = target.unwrap_or_else(|| ".".to_string());
    let git_dir = match run_git(&["rev-parse", "--git-dir"], Path::new(&path)) {
        Ok(d) => d.trim().to_string(),
        Err(e) => {
            eprintln!("Error: {} is not a git repo ({})", path, e);
            return 2;
        }
    };
    let git_dir_path = if Path::new(&git_dir).is_absolute() {
        PathBuf::from(&git_dir)
    } else {
        Path::new(&path).join(&git_dir)
    };
    let hooks_dir = git_dir_path.join("hooks");
    if let Err(e) = fs::create_dir_all(&hooks_dir) {
        eprintln!("Error creating hooks dir: {}", e);
        return 2;
    }
    let hook_path = hooks_dir.join("pre-commit");
    if hook_path.exists() {
        let existing = fs::read_to_string(&hook_path).unwrap_or_default();
        if !existing.contains("DARK SECRET SCANNER") {
            let backup = hooks_dir.join("pre-commit.bak");
            if backup.exists() {
                eprintln!("Error: existing pre-commit hook and backup both present. Move one manually.");
                return 2;
            }
            if let Err(e) = fs::rename(&hook_path, &backup) {
                eprintln!("Error backing up existing hook: {}", e);
                return 2;
            }
            println!("Existing hook backed up to {}", backup.display());
        }
    }
    let exe = env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "dark-secret-scanner".to_string());
    let script = format!(
        "#!/bin/sh\n\
         # Installed by DARK SECRET SCANNER v{} by {}\n\
         # Blocks commits that contain high-confidence secrets.\n\
         if [ -x \"{}\" ]; then\n\
         \x20 exec \"{}\" scan --staged --no-color\n\
         elif command -v dark-secret-scanner >/dev/null 2>&1; then\n\
         \x20 exec dark-secret-scanner scan --staged --no-color\n\
         else\n\
         \x20 echo \"dark-secret-scanner not found, skipping secret scan\"\n\
         \x20 exit 0\n\
         fi\n",
        VERSION, AUTHOR, exe, exe
    );
    if let Err(e) = fs::write(&hook_path, script) {
        eprintln!("Error writing hook: {}", e);
        return 2;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755));
    }
    println!("Pre-commit hook installed: {}", hook_path.display());
    println!("It scans staged files and blocks commits with high-confidence secrets.");
    0
}

fn prompt(label: &str) -> Option<String> {
    print!("{}", label);
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) => None,
        Ok(_) => Some(line.trim().to_string()),
        Err(_) => None,
    }
}

fn interactive_menu(no_color: bool) -> i32 {
    let colors = Colors::new(no_color);
    print!("{}", banner(&colors));
    loop {
        print!("{}", menu_text(&colors));
        let choice = match prompt("Select option: ") {
            Some(c) => c,
            None => return 0,
        };
        let opts = Options { min_score: 50, no_color, ..Default::default() };
        match choice.as_str() {
            "1" | "01" => {
                if let Some(path) = prompt("Folder path: ") {
                    if !path.is_empty() {
                        run_scan("scan", Some(path), &opts);
                    }
                }
            }
            "2" | "02" => {
                if let Some(url) = prompt("GitHub repo URL: ") {
                    if !url.is_empty() {
                        run_scan("scan", Some(url), &opts);
                    }
                }
            }
            "3" | "03" => {
                if let Some(path) = prompt("Repo path: ") {
                    if !path.is_empty() {
                        run_scan("history", Some(path), &opts);
                    }
                }
            }
            "4" | "04" => println!("{}", help_text()),
            "0" | "00" => {
                println!("Stay safe. Follow {}", AUTHOR);
                return 0;
            }
            "" => continue,
            _ => println!("Invalid option. Choose 01-04 or 00."),
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = if args.is_empty() {
        interactive_menu(false)
    } else {
        match args[0].as_str() {
            "help" | "-h" | "--help" => {
                println!("{}", help_text());
                0
            }
            "--version" | "-V" | "version" => {
                println!("dark-secret-scanner {}", VERSION);
                0
            }
            "rules" => {
                println!("DARK SECRET SCANNER v{} - {} rules", VERSION, rule_count());
                for def in RULES {
                    println!("  {:32} {} (base {})", def.id, def.name, def.base);
                }
                0
            }
            "scan" | "history" => {
                let mode = args[0].clone();
                match parse_options(&args[1..]) {
                    Ok((target, opts)) => run_scan(&mode, target, &opts),
                    Err(e) => {
                        eprintln!("Error: {}\n\n{}", e, help_text());
                        2
                    }
                }
            }
            "install-hook" => install_hook(args.get(1).cloned()),
            "--no-color" if args.len() == 1 => interactive_menu(true),
            other => {
                eprintln!("Unknown command: {}\n\n{}", other, help_text());
                2
            }
        }
    };
    process::exit(code);
}

// -------------------------------------------------------------------- tests
#[cfg(test)]
mod tests {
    use super::*;

    fn scan1(line: &str) -> Vec<Finding> {
        scan_text(line, "app.py", &None)
    }
    fn has_rule(findings: &[Finding], id: &str) -> bool {
        findings.iter().any(|f| f.rule_id == id)
    }
    fn b64_encode(data: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(TABLE[(n >> 18) as usize & 63] as char);
            out.push(TABLE[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
            out.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
        }
        out
    }

    #[test]
    fn rule_count_at_least_60() {
        assert!(rule_count() >= 60, "only {} rules", rule_count());
    }

    #[test]
    fn masking_never_shows_full_secret() {
        let secret = format!("ghp_{}", "aB3dEf6h".repeat(4));
        let masked = mask(&secret);
        assert_eq!(masked.len(), 10);
        assert!(masked.contains("****"));
        assert!(!masked.contains(&secret[8..20]));
        assert_eq!(mask("short"), "****");
    }

    #[test]
    fn entropy_high_vs_low() {
        assert!(entropy("aB3dEf6hJk9mNp2Qr5St") > 4.0);
        assert!(entropy("aaaaaaaaaaaa") < 0.1);
    }

    #[test]
    fn bengali_digits_normalized() {
        let (out, changed) = normalize_bengali_digits("pin: ১২৩৪");
        assert!(changed);
        assert!(out.contains("1234"));
    }

    #[test]
    fn aws_access_key_detected() {
        let line = format!("aws_key = \"AKIA{}\"", "7F3K9Q2W8E5R1T6Y");
        let f = scan1(&line);
        assert!(has_rule(&f, "aws-access-key"), "{:?}", f);
    }

    #[test]
    fn github_pat_detected() {
        let line = format!("token = \"ghp_{}\"", "aB3dEf6h".repeat(4) + "aB3d");
        assert!(has_rule(&scan1(&line), "github-pat"));
    }

    #[test]
    fn google_api_key_detected() {
        let line = format!("key = \"AIza{}\"", "Ab3dEf6h".repeat(4) + "Ab3");
        assert!(has_rule(&scan1(&line), "google-api-key"));
    }

    #[test]
    fn stripe_live_key_detected() {
        let line = format!("stripe = \"sk_live_{}\"", "aB3dEf6hJk9mNp2Qr5St8Vw1");
        assert!(has_rule(&scan1(&line), "stripe-live-key"));
    }

    #[test]
    fn telegram_bot_token_detected() {
        let line = format!("bot = \"{}:AA{}\"", "987654321", "aB3dEf6h".repeat(4));
        assert!(has_rule(&scan1(&line), "telegram-bot-token"));
    }

    #[test]
    fn jwt_detected() {
        let jwt = format!("eyJ{}.eyJ{}.{}", "aB3dEf6hJk9m", "Np2Qr5St8Vw1", "Yz4Ab7Cd0Ef3Gh6Jk9");
        assert!(has_rule(&scan1(&format!("auth = \"{}\"", jwt)), "jwt"));
    }

    #[test]
    fn private_key_block_detected() {
        let line = format!("-----BEGIN {} PRIVATE KEY-----", "RSA");
        assert!(has_rule(&scan1(&line), "rsa-private-key"));
    }

    #[test]
    fn openai_and_anthropic_detected() {
        let a = format!("k = \"sk-proj-{}\"", "aB3dEf6hJk9mNp2Qr5St8Vw1Yz4");
        assert!(has_rule(&scan1(&a), "openai-api-key"));
        let b = format!("k = \"sk-ant-api03-{}\"", "aB3dEf6hJk9mNp2Qr5St8Vw1Yz4");
        assert!(has_rule(&scan1(&b), "anthropic-api-key"));
    }

    #[test]
    fn sendgrid_detected() {
        let line = format!("k = \"SG.{}.{}\"", "aB3dEf6hJk9mNp2Qr5St8V", "w1Yz4Ab7Cd0Ef3Gh6Jk9mNp2Qr5St8Vw1Yz4Ab7Cd0E");
        assert!(has_rule(&scan1(&line), "sendgrid-api-key"));
    }

    #[test]
    fn generic_password_in_env_detected() {
        let f = scan_text("DB_PASSWORD=R7k9Q2w8E5r1T6y3\n", ".env", &None); // dark-secret-scanner:allow
        assert!(!f.is_empty());
        assert!(f.iter().all(|x| x.score >= 50));
    }

    #[test]
    fn database_url_detected() {
        let line = format!("DATABASE_URL=postgres://admin:{}@db.internal:5432/app", "R7k9Q2w8E5r1"); // dark-secret-scanner:allow
        assert!(has_rule(&scan_text(&line, ".env", &None), "database-url"));
    }

    #[test]
    fn wordpress_db_password_detected() {
        let line = format!("define('DB_PASSWORD', '{}');", "R7k9Q2w8E5r1T6y3");
        assert!(has_rule(&scan_text(&line, "wp-config.php", &None), "wordpress-db-password"));
    }

    #[test]
    fn laravel_app_key_detected() {
        let line = format!("APP_KEY=base64:{}", "aB3dEf6hJk9mNp2Qr5St8Vw1Yz4Ab7Cd0Ef3Gh6Jk9mN=");
        assert!(has_rule(&scan_text(&line, ".env", &None), "laravel-app-key"));
    }

    #[test]
    fn bkash_credential_detected() {
        let line = format!("bkash_app_secret = \"{}\"", "aB3dEf6hJk9mNp2Qr5St8Vw1");
        assert!(has_rule(&scan1(&line), "bkash-credential"));
    }

    #[test]
    fn sslcommerz_credential_detected() {
        let line = format!("sslcommerz_store_passwd = \"{}\"", "R7k9Q2w8E5r1T6y3");
        assert!(has_rule(&scan1(&line), "sslcommerz-credential"));
    }

    #[test]
    fn nagad_credential_detected() {
        let line = format!("nagad_private_key = \"{}\"", "aB3dEf6hJk9mNp2Qr5St8Vw1Yz4");
        assert!(has_rule(&scan1(&line), "nagad-credential"));
    }

    #[test]
    fn bengali_context_assignment_detected() {
        // Bengali comment above a neutral variable name (input pattern only).
        let text = format!("// আমার পাসওয়ার্ডটা এখানে, শেয়ার করো না\nx1 = \"{}\"\n", "R7k9Q2w8E5r1T6y3"); // dark-secret-scanner:allow
        let f = scan_text(&text, "app.py", &None);
        assert!(has_rule(&f, "bengali-context-secret"), "{:?}", f);
    }

    #[test]
    fn bengali_comment_token_detected() {
        let line = format!("// গোপন টোকেন: {}", "aB3dEf6hJk9mNp2Qr5St8Vw1"); // dark-secret-scanner:allow
        let f = scan1(&line);
        assert!(has_rule(&f, "bengali-context-secret"), "{:?}", f);
    }

    #[test]
    fn banglish_context_assignment_detected() {
        let text = format!("// amar secret key ta ekhane, share koro na\nk = \"{}\"\n", "R7k9Q2w8E5r1T6y3"); // dark-secret-scanner:allow
        let f = scan_text(&text, "app.js", &None);
        assert!(has_rule(&f, "banglish-context-secret"), "{:?}", f);
    }

    #[test]
    fn placeholders_dropped() {
        assert!(scan1("api_key = \"your_api_key_here\"").is_empty());
        assert!(scan1("password = \"changeme\"").is_empty());
        assert!(scan1("api_key = \"example_key_123456\"").is_empty());
        assert!(scan1("token = \"dummy_token_value\"").is_empty());
    }

    #[test]
    fn env_reference_not_flagged() {
        assert!(scan1("api_key = process.env.API_KEY").is_empty());
        assert!(scan1("password = \"${DB_PASSWORD}\"").is_empty());
    }

    #[test]
    fn benign_bengali_comment_not_flagged() {
        // Bengali comment about password checking, but no secret value.
        assert!(scan1("// এই ফাংশনটা পাসওয়ার্ড যাচাই করে").is_empty());
        assert!(scan1("// password check korar function").is_empty());
    }

    #[test]
    fn benign_sentence_not_flagged() {
        assert!(scan1("message = \"password reset successful for user\"").is_empty());
    }

    #[test]
    fn base64_encoded_secret_detected() {
        let pat = format!("ghp_{}", "aB3dEf6h".repeat(4) + "aB3d");
        let blob = b64_encode(pat.as_bytes());
        let line = format!("encoded_value = \"{}\"", blob);
        let f = scan1(&line);
        assert!(f.iter().any(|x| x.encoded && x.rule_id == "github-pat"), "{:?}", f);
    }

    #[test]
    fn hex_encoded_secret_detected() {
        let key = format!("sk_live_{}", "aB3dEf6hJk9mNp2Qr5St8Vw1");
        let hex: String = key.bytes().map(|b| format!("{:02x}", b)).collect();
        let line = format!("data = \"{}\"", hex);
        let f = scan1(&line);
        assert!(f.iter().any(|x| x.encoded && x.rule_id == "stripe-live-key"), "{:?}", f);
    }

    #[test]
    fn allow_marker_suppresses() {
        let line = format!("api_key = \"{}\" // {}", "aB3dEf6hJk9mNp2Qr5St8Vw1", ALLOW_MARKER);
        assert!(scan1(&line).is_empty());
    }

    #[test]
    fn fingerprint_stable() {
        assert_eq!(
            fingerprint("aws-access-key", ".env", "AKIA****6Y"),
            fingerprint("aws-access-key", ".env", "AKIA****6Y")
        );
        assert_ne!(
            fingerprint("aws-access-key", ".env", "AKIA****6Y"),
            fingerprint("aws-access-key", "other.env", "AKIA****6Y")
        );
    }

    #[test]
    fn high_entropy_config_value_detected_checksum_ignored() {
        let line = format!("value_x = \"{}\"", "aB3dEf6hJk9mNp2Qr5St8Vw1Yz4");
        let f = scan_text(&line, "config.json", &None);
        assert!(has_rule(&f, "high-entropy-assignment"), "{:?}", f);
        let checksum = format!("checksum = \"{}\"", "a1b2c3d4".repeat(8));
        let f2 = scan_text(&checksum, "config.json", &None);
        assert!(!has_rule(&f2, "high-entropy-assignment"));
    }

    #[test]
    fn banner_fits_phone_and_has_version() {
        let text = banner(&Colors { enabled: false });
        for line in text.lines() {
            assert!(line.chars().count() <= 46, "line too wide: {}", line);
        }
        assert!(text.contains("3.0.7"));
        assert!(text.contains("DARK IBRAHIM"));
        let menu = menu_text(&Colors { enabled: false });
        for line in menu.lines() {
            assert!(line.chars().count() <= 46, "menu line too wide: {}", line);
        }
    }

    #[test]
    fn glob_and_ignore_matching() {
        assert!(glob_match("*.log", "debug.log"));
        assert!(glob_match("tests/*", "tests/a.py"));
        assert!(!glob_match("*.log", "debug.txt"));
        assert!(ignored("vendor/lib.php", &["vendor".to_string()]));
    }

    #[test]
    fn slack_and_discord_webhook_detected() {
        let slack = format!("slack = \"xoxb-{}-{}-{}\"", "123456789012", "1234567890123", "aB3dEf6hJk9mNp2Qr5St8Vw");
        assert!(has_rule(&scan1(&slack), "slack-token"));
        let hook = format!("hook = \"https://discord.com/api/webhooks/{}/{}\"", "123456789012345678", "aB3dEf6h".repeat(8));
        assert!(has_rule(&scan1(&hook), "discord-webhook"));
    }

    #[test]
    fn benign_encoded_banner_not_flagged_by_next_line() {
        let blob = b64_encode(b"hello world this is a public banner text for everyone");
        let text = format!("encoded_banner = \"{}\"\nheaders = {{\"Authorization\": \"Bearer ${{TOKEN}}\"}}\n", blob);
        assert!(scan_text(&text, "benign.py", &None).is_empty());
    }

    #[test]
    fn pem_and_key_files_scannable() {
        assert!(is_scannable(Path::new("key.pem")));
        assert!(is_scannable(Path::new("id_rsa.key")));
        assert!(is_scannable(Path::new(".env.production")));
        assert!(!is_scannable(Path::new("photo.png")));
    }

    #[test]
    fn masked_example_and_clone_url_not_flagged() {
        assert!(scan1("Secret: AKIA****Y2").is_empty());
        assert!(scan1("git clone https://github.com/darkibrahim193-tech/dark-secret-scanner.git").is_empty());
    }

    #[test]
    fn json_escape_works() {
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
    }
}
