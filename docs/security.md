# Security boundaries

| Threat | Controls | Residual risk |
| --- | --- | --- |
| Unauthorized AWS reads | Fixed account role, fixed region, 256-bit owner token, production-only OIDC trust, short-lived sessions, read-only API list | A compromised owner token grants report access. Compromised production code can use the role directly. Protect deploy permissions and rotate credentials. |
| Wrong account or public bucket access | Authenticated identity lookup, regional bucket listing, expected owner checks and no object reads | Account metadata and identifiers remain sensitive. Guard local files and downloads. |
| Malicious imports | Bounded schema, catalog allowlist, duplicate rejection, escaped React text, CSV formula neutralization, self-hosted scripts and CSP | Imports are unsigned and can misrepresent account state. Verify provenance before acting. |
| Incomplete inventory | Redacted collection errors, explicit partial status, no pass rate for partial reports, missing results excluded from fixes | AWS can omit inaccessible resources without an error. Review permissions, service support and region selection. |
| Report disclosure | No analytics, no upload on file import, token cleared from the form, no server-side report store, no-store response header | Browser extensions, shared profiles, downloads and compromised origins can expose saved data. Prefer ephemeral review. |
| Abuse or timeouts | No client-selected role, fixed request budget, SDK retry limits and hosted size limit | The endpoint still incurs compute cost. Set request limits and usage alerts at the hosting provider. |

## Response

If access is suspected to have leaked, remove the AWS trust relationship, revoke active role sessions via IAM, rotate the workspace token and review CloudTrail for role assumptions and metadata calls. Restrict old deployments and remove saved reports from affected devices. Re-establish access only after verifying the deployed source and team permissions.

Do not include credentials, raw reports or unredacted resource identifiers in issues or pull requests.
