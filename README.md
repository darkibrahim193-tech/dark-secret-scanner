```
 ____    _    ____  _  __
|  _ \  / \  |  _ \| |/ /
| | | |/ _ \ | |_) | ' /
| |_| / ___ \|  _ <| . \
|____/_/   \_\_| \_\_|\_\
  S E C R E T   S C A N N E R
+--------------------------------------------+
| Tool    : DARK SECRET SCANNER              |
| Author  : DARK IBRAHIM                     |
| Version : 3.0.7                            |
| GitHub  : github.com/darkibrahim193-tech   |
| Telegram: t.me/DarkSovereign1              |
+--------------------------------------------+
```

![DARK IBRAHIM logo](logo.jpg)

# DARK SECRET SCANNER v3.0.7

Secret scanner for folders, GitHub repos and full git history — built in
**Rust + Regex + an offline smart-scoring engine**. It finds leaked `.env`
values, API keys, tokens, passwords and private keys before attackers do.

- **Author:** DARK IBRAHIM
- **GitHub:** https://github.com/darkibrahim193-tech
- **Telegram:** https://t.me/DarkSovereign1
- **Website:** https://darkibrahim193-tech.github.io/

## Why this scanner?

Most scanners only understand English code. Developers in Bangladesh often
write comments in **Bengali** or **Banglish** (Bengali in English letters)
right next to real secrets — and use Bangladesh payment gateways that global
scanners do not know. DARK SECRET SCANNER was built for exactly that:

- **Bengali + Banglish context detection** — secret-context words in Bengali
  script or Banglish near a value raise confidence and catch secrets with
  neutral variable names that generic rules miss. Bengali digits in values
  are normalized too. (Tool output is English-only; Bengali is used only as
  search patterns.)
- **Bangladesh payment patterns** — bKash, Nagad, SSLCommerz, ShurjoPay and
  PortWallet credentials, including filename context (e.g. a `bkash.php`
  config).
- **86 detection rules** — AWS, GitHub, Google, Stripe, Slack, Telegram,
  Discord, OpenAI, Anthropic, Hugging Face, npm, PyPI, Docker Hub, Azure,
  GCP service accounts, Facebook, Twitter/X, Shopify, Twilio, SendGrid,
  Mailgun, Square, PayPal/Braintree, Heroku, DigitalOcean, Linode, Vultr,
  Cloudflare, Sentry, Supabase, PlanetScale, GitLab, JWT, private key
  blocks (RSA/EC/OpenSSH/DSA/PGP), database URLs, WordPress salts, Laravel
  `APP_KEY`, FTP/cPanel credentials and more. Run `rules` to list them all.
- **Encoded-secret rescan** — base64, hex and URL-encoded blobs are decoded
  (up to 2 levels) and rescanned with the same rules.
- **Explainable confidence score (0–100)** — every finding shows *why* it
  was flagged: pattern strength, Shannon entropy, English/Bengali/Banglish
  context, file type and encoding. This is offline smart scoring, not cloud
  AI: **found secrets are never sent anywhere**, and there are no network
  calls except cloning a repo URL you give it.
- **Masked by default, always** — terminal, JSON, SARIF and HTML reports
  only ever show a masked secret (first 4 + `****` + last 2). Your report
  can never become the leak.
- **Git history scanning** — secrets deleted in later commits are still
  caught, with commit attribution.
- **Parallel scanning** with std threads, scan time in the summary.
- **Baseline + allowlist** — `--baseline` suppresses known findings,
  `dark-secret-scanner:allow` comment marker allowlists a line, and
  `.darksecretsignore` skips paths.
- **Pre-commit hook** — `install-hook` blocks commits containing
  high-confidence secrets.
- **Phone-friendly ASCII banner + menu** (ISF style, fits narrow screens),
  ANSI colors with `--no-color` / `NO_COLOR` support.

## Benchmark vs gitleaks

Head-to-head on a 51-planted-fake-secret corpus (standard tokens, `.env`,
Bengali/Banglish comments, Bangladesh payment configs, wp-config, encoded
secrets, a deleted-in-history secret) plus 20 benign/placeholder lines.
Full method and honest caveats in [BENCHMARK.md](BENCHMARK.md).

| Tool | Caught | Missed | False positives (benign lines) |
|---|---|---|---|
| DARK SECRET SCANNER v3.0.7 | **51 / 51** | 0 | 0 / 20 |
| gitleaks 8.30.1 | 36 / 51 | 15 | 0 / 20 |

The corpus was designed by us and includes Bengali/Banglish and Bangladesh
categories gitleaks does not target, so read BENCHMARK.md before quoting
the numbers. gitleaks remains a mature tool with 222 built-in rules.

## Setup

Install Rust (skip if you already have it):

```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Clone the repo:

```
git clone https://github.com/darkibrahim193-tech/dark-secret-scanner.git
```

Enter the folder:

```
cd dark-secret-scanner
```

Build the release binary:

```
cargo build --release
```

Run the interactive menu:

```
./target/release/dark-secret-scanner
```

## Usage

Scan a folder:

```
./target/release/dark-secret-scanner scan /path/to/project
```

Scan a GitHub repo URL (clones to a temp folder, scans files + history,
then deletes the clone):

```
./target/release/dark-secret-scanner scan https://github.com/user/repo
```

Scan full git history of a local repo (catches deleted secrets):

```
./target/release/dark-secret-scanner history /path/to/repo
```

Write masked JSON + SARIF + HTML reports:

```
./target/release/dark-secret-scanner scan /path/to/project --json report.json --sarif report.sarif --html report.html
```

Suppress known findings with a baseline (a previous JSON report):

```
./target/release/dark-secret-scanner scan /path/to/project --baseline report.json
```

Install the pre-commit hook in a repo:

```
./target/release/dark-secret-scanner install-hook /path/to/repo
```

List all 86 rules:

```
./target/release/dark-secret-scanner rules
```

Interactive menu (no arguments):

```
[01] Scan a folder
[02] Scan a GitHub repo URL
[03] Scan git history
[04] Help
[00] Exit
```

Exit code is `1` when a high-confidence finding (score >= 80) exists, so it
drops straight into CI and pre-commit hooks. Use `--min-score <n>` to tune
the reporting threshold (default 50).

## Example output (secrets always masked)

```
[CRITICAL 100] AWS Access Key ID
  File  : .env:3
  Secret: AKIA****Y2
  Why   : matched AWS Access Key ID pattern; English secret-context words nearby; sensitive file type (.env/config)
[CRITICAL 98] Secret With Bengali Context
  File  : app.py:12
  Secret: R7k9****y3
  Why   : matched Secret With Bengali Context pattern; Bengali secret-context words nearby
```

## How scoring works

Each finding starts from its rule's base score, then adjusts for value
entropy, nearby context words (English, Bengali script, Banglish — including
the comment line above the assignment), sensitive file types (`.env`,
config, credentials) and encoding. Placeholder values (`your_api_key_here`,
`changeme`, `example...`, env-var references like `process.env.API_KEY`)
are filtered out. Severity: CRITICAL >= 90, HIGH >= 80, MEDIUM >= 65,
LOW below that.

## Allowlisting

- Add the comment marker `dark-secret-scanner:allow` on a line to skip it
  (for test fixtures and rule definitions).
- Put path patterns (one per line, `*`/`?` globs) in `.darksecretsignore`
  in the scan root.
- Use `--baseline report.json` to suppress previously reviewed findings.

## Honest limitations

- 86 rules vs gitleaks' 222 mature rules — coverage of obscure SaaS tokens
  is still growing.
- Static analysis only: it does not verify whether a found credential is
  still active (by design — secrets are never sent anywhere).
- Archive scanning (zip/tar) is not implemented yet.
- Tested on Linux x86_64. ARM64 / NetHunter / Termux builds need on-device
  verification (`cargo build --release` on the device).

## Disclaimer

For educational purposes and authorized security testing only. Only scan
repositories you own or have explicit permission to test. DARK IBRAHIM is
not responsible for any misuse. If you find a real secret: **rotate/revoke
it immediately** — deleting it from the file does not remove it from git
history.

## License

MIT — see [LICENSE](LICENSE).
