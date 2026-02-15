# PipeGuard 🛡️

**CI/CD Pipeline Supply Chain Security Scanner & Auto-Hardening Engine**

Catch unpinned Actions, script injection, overpermissioned tokens, and `pull_request_target` risks — before attackers do.

## 🚀 Quick Start

```bash
go install github.com/pipeguard/pipeguard@latest

# Scan current repo
pipeguard .

# Scan a single workflow
pipeguard .github/workflows/ci.yml
```

## 📊 Why Pay for PipeGuard?

The tj-actions/changed-files supply chain attack (March 2025) hit **23,000+ repos** in one weekend.
Every unpinned Action is an open door. PipeGuard slams them shut.

**ROI**: One supply chain incident costs $50k-$500k+. PipeGuard costs $49/month.

## 💰 Pricing

| Feature | Free | Pro $49/mo | Team $149/mo | Enterprise $299/mo |
|---|---|---|---|---|
| Core rules (5) | ✅ | ✅ | ✅ | ✅ |
| Advanced rules (20+) | ❌ | ✅ | ✅ | ✅ |
| SARIF/JSON output | ❌ | ✅ | ✅ | ✅ |
| Auto-fix PRs | ❌ | ✅ | ✅ | ✅ |
| Repos | 3 | 10 | 50 | Unlimited |
| Org-wide scanning | ❌ | ❌ | ✅ | ✅ |
| Policy engine | ❌ | ❌ | ✅ | ✅ |
| SOC2/ISO27001 reports | ❌ | ❌ | ❌ | ✅ |
| SSO + audit log | ❌ | ❌ | ❌ | ✅ |

## Rules (Free Tier)

| Rule | Severity | Description |
|---|---|---|
| `unpinned-action` | CRITICAL | Action not pinned to full commit SHA |
| `script-injection` | CRITICAL | Dangerous `${{ }}` interpolation in `run:` |
| `missing-permissions` | HIGH | No top-level `permissions:` block |
| `pull-request-target` | CRITICAL | `pull_request_target` gives fork PRs write access |
| `self-hosted-no-perms` | HIGH | Self-hosted runner without job-level permissions |

## Exit Codes

- `0` — No issues found
- `1` — Non-critical issues found
- `2` — Critical issues found

## License

BSL 1.1 — Free for teams < 5 devs. Commercial license required above that.
