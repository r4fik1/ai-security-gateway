# Security Policy

## Scope

`AI Security Gateway` is a proprietary, source-available research/portfolio
project (Master's thesis prototype). It is provided "as is" for study and
non-commercial evaluation and is **not** intended to be run as-is in
production without an independent security assessment.

## Reporting a vulnerability

If you discover a security issue, please report it privately and responsibly.

- **Do not** open a public GitHub issue for security-sensitive reports.
- Contact the author directly via
  [LinkedIn](https://www.linkedin.com/in/marcos-martin-gutierrez/).
- Please include: a description of the issue, affected component
  (`app/security/*`, gateway, dashboard, …), reproduction steps and, if
  possible, a suggested remediation.

You can expect an acknowledgement and, where applicable, a coordinated
timeline for any fix or public discussion.

## Handling secrets

- Never commit real API keys or credentials. Use `.env` (git-ignored); see
  `.env.example` for the expected variables.
- The gateway persists operational metrics locally to `data/metrics.db`
  (also git-ignored). Review it before sharing logs or backups.
