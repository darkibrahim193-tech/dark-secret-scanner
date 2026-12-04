# Changelog

## v3.0.7 - 2026-12-04

Initial release of DARK SECRET SCANNER by DARK IBRAHIM.

- Rust + Regex + offline smart-scoring engine (explainable 0-100 confidence,
  secrets never sent anywhere, always masked in output).
- 86 detection rules: cloud/platform tokens, AI services, payments,
  messaging/social, email services, SaaS tokens, JWT, private key blocks,
  database/basic-auth URLs, WordPress salts, Laravel APP_KEY, FTP/cPanel,
  generic assignments.
- Bengali + Banglish secret-context detection (comment above or same line),
  Bengali digit normalization. English-only display.
- Bangladesh payment gateway patterns: bKash, Nagad, SSLCommerz, ShurjoPay,
  PortWallet (including filename context).
- Encoded-secret rescan: base64 / hex / URL-encoded blobs decoded up to
  2 levels and rescanned.
- Folder scan (parallel, std threads), GitHub repo URL clone scan
  (files + history, temp clone cleaned up), full git history scan,
  staged-files scan for pre-commit.
- Reports: masked JSON, SARIF and HTML. Baseline suppression,
  `dark-secret-scanner:allow` line marker, `.darksecretsignore` paths.
- Pre-commit hook installer (`install-hook`).
- Phone-friendly ASCII banner + interactive menu (ISF style), ANSI colors
  with `--no-color` / `NO_COLOR`.
- Head-to-head benchmark vs gitleaks 8.30.1 on a 51-secret corpus:
  51/51 caught, 0 false positives (gitleaks 36/51, 0 FP). See BENCHMARK.md
  for method and honest caveats.
- 39 automated tests.
