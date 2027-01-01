# Changelog

## Unreleased

- `--starttls smtp` grades mail servers.
- Warns when a trusted certificate expires within 14 days, and reports the days left in `--json`.
- A Strict-Transport-Security header lasting under six months, or `max-age=0`, no longer counts as protection.
- Redirected output on Windows no longer crashes on host names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- `--file` checks a list of servers.
## 0.1.0

- First version.
