# Security Policy

## If this scanner finds a real secret in your repo

1. **Rotate/revoke the secret immediately** at the provider (AWS, GitHub,
   Stripe, bKash, etc.). Deleting the line is NOT enough — the secret stays
   in git history and may already have been copied.
2. Remove it from the code and load it from environment variables instead.
3. Rewrite git history if needed (e.g. `git filter-repo`), then force-push
   and tell collaborators to re-clone.
4. Check provider logs for abuse of the leaked credential.

## Reporting a problem with this tool

- GitHub: https://github.com/darkibrahim193-tech
- Telegram: https://t.me/DarkSovereign1

Please do not include real secrets in bug reports. Use fake values with the
same format.

## Design guarantees

- Found secrets are always masked in terminal and report output.
- No network calls except cloning a repo URL you explicitly give it.
- The scoring engine is fully offline; nothing is uploaded anywhere.
