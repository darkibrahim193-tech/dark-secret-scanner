# Benchmark: DARK SECRET SCANNER v3.0.7 vs gitleaks 8.30.1

Measured 2026-12-04 on Linux x86_64. All secrets in the corpus are fake,
generated for this benchmark. The corpus itself is not shipped in this repo
(it contains pattern-matching fake secrets that would trip GitHub push
protection); categories are listed below so anyone can rebuild an equivalent
corpus.

## Corpus

A small git repo with 2 commits:

- **51 planted fake secrets** across: AWS access/secret keys, GitHub PAT +
  fine-grained PAT, Google API key, Stripe, Slack, Telegram bot, Discord
  webhook, JWT, OpenAI, Anthropic, Hugging Face, npm, SendGrid, Shopify,
  DigitalOcean, GitLab, Firebase, Cloudflare (context), Sentry DSN,
  Supabase, generic API key, Authorization Bearer header, basic-auth URL,
  RSA private key block, `.env` values (DB/JWT/mail passwords, database
  URL, Laravel `APP_KEY`), Bangladesh gateways (bKash app key/secret,
  Nagad private key, SSLCommerz store id + store password, ShurjoPay,
  PortWallet), WordPress `DB_PASSWORD` + salts, **Bengali-comment secrets**
  (3), **Banglish-comment secrets** (3), **encoded secrets** (base64 GitHub
  PAT, hex Stripe key, URL-encoded database URL), and **1 secret deleted
  in the second commit** (history-only catch).
- **20 benign lines** that must not be flagged: placeholders
  (`your_api_key_here`, `changeme`, dummy token), env-var references,
  a password-reset message string, Bengali/Banglish comments with no secret,
  a SHA-256 checksum, a UUID, a public key header, a localhost database URL
  without password, sandbox/your-store-id placeholders, a base64 public
  banner text, a `Bearer ${TOKEN}` template, an FTP host, a version string,
  and descriptive sentences.

Counting is line-based: a planted secret counts as caught if the tool
reports any finding on its exact file+line; a benign line counts as a false
positive if the tool reports any finding on it.

## Results

| Tool | Mode | Caught | Missed | False positives | Total findings | Wall time |
|---|---|---|---|---|---|---|
| DARK SECRET SCANNER v3.0.7 | folder + history | **51 / 51** | 0 | 0 / 20 | 52 | ~0.4 s (two runs) |
| gitleaks 8.30.1 | `git` (history) | 36 / 51 | 15 | 0 / 20 | 37 | ~0.7 s |

Wall times are for this tiny corpus and include process startup; they are
not a meaningful speed comparison for large repos.

### Categories DARK SECRET SCANNER caught that gitleaks missed

- All 3 Bengali-comment secrets and all 3 Banglish-comment secrets
  (neutral variable names, context only in the comment).
- SSLCommerz store ID (Bangladesh gateway credential pair).
- URL-encoded database URL (decoded and rescanned).
- Anthropic API key, Telegram bot token, Discord webhook, Sentry DSN,
  Authorization Bearer header, basic-auth URL, database URL with password,
  Laravel `APP_KEY`.

### Categories gitleaks caught that DARK SECRET SCANNER missed

- None in this corpus.

## Honest caveats — read before quoting

1. **We designed the corpus.** It deliberately includes Bengali/Banglish
   and Bangladesh-gateway categories that gitleaks does not target. That is
   the point of this tool, but it means the headline number is not a
   neutral, general-purpose comparison.
2. **Fake values are not real tokens.** Some gitleaks misses (Telegram,
   Anthropic, Discord webhook) may be entropy/length validation rejecting
   our generated values; real tokens in the wild may well be caught by
   gitleaks. We used realistic lengths/formats where known, but only real
   leaked corpora would settle it.
3. **Rule count:** gitleaks ships 222 built-in rules; DARK SECRET SCANNER
   v3.0.7 ships 86. For obscure SaaS tokens, gitleaks coverage is broader
   and battle-tested.
4. **Features not compared:** gitleaks archive scanning, its TOML config
   ecosystem, GitHub Action and years of false-positive tuning on real
   repos. DARK SECRET SCANNER counters with masked-by-default reports,
   explainable scoring, Bengali/Banglish + Bangladesh patterns and encoded
   rescan.
5. Both tools had **zero false positives** on the 20 benign lines here;
   real-world false-positive rates need testing on large real repos.

## Verdict

On secrets written the way Bangladeshi developers actually write them —
Bengali/Banglish comments, local payment gateways, `.env` files — DARK
SECRET SCANNER catches things gitleaks misses, with no false positives on
this corpus. As a general-purpose replacement for gitleaks everywhere, it
is not there yet; as a specialized scanner for this context, it wins its
home ground.
