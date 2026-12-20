# CloudSentinel

[![Verify](https://github.com/AyyamAghali/CloudSentinel/actions/workflows/check.yml/badge.svg)](https://github.com/AyyamAghali/CloudSentinel/actions/workflows/check.yml)

Run 18 read-only AWS security checks, investigate failures and verify fixes across snapshots. The dashboard starts empty and only displays assessments you collect or import. No AWS keys are entered in the browser.

[Open CloudSentinel](https://cloudsentinel-ivory.vercel.app) · [Security model](docs/security.md) · [Collector source](engine/scanner.py)

![CloudSentinel security overview before a first scan](docs/overview.png)

## Run a scan

1. In the dashboard select **Start scan**. Choose a commercial AWS region and review the [collector](engine/scanner.py) and [permission policy](public/read-only-policy.json).
2. Open [AWS CloudShell](https://console.aws.amazon.com/cloudshell/home) in an authorized account. Use a dedicated read-only role. Copy the command from the dashboard. It verifies the matching scanner digest before running Python. Review the code and origin independently before running any downloaded script.
3. Download the resulting JSON using **Actions → Download file** in CloudShell. Choose **Import report**. The dashboard parses reports locally. Save only on a trusted device.
4. Open a finding to see the affected resource, evidence and remediation. Re-run after a change and open the new report with the older one saved. Export CSV for remediation tracking or JSON for re-import.

For a local scan with an existing AWS CLI profile, run from the repository root with the Python dependencies installed.

```sh
python3 engine/scanner.py --profile security-audit --region eu-central-1 --output scan.json
```

The scanner uses the standard boto3 credential chain. It creates a new owner-only file and refuses to overwrite existing output. Exit status 0 indicates completed collection, 2 indicates partial results, and 1 indicates failure. Failed controls do not change the collection exit status. CloudShell includes boto3. If its S3 paginator is outdated, use the pinned local environment.

## What gets measured

| Scope | Checks |
| --- | --- |
| IAM · global | Root MFA and access keys, minimum password length, console user MFA, unconditional administrative grants in customer-managed policy default versions |
| S3 | Account and regional bucket public access blocks, bucket policy status and versioning |
| EC2 · selected region | IPv4 and IPv6 world-open SSH and RDP rules, EBS encryption default and instance metadata settings |
| RDS · selected region | DB instance public accessibility, storage encryption and backup retention |
| CloudTrail | Active multi-region logging and multi-region trail log file validation |

A pass rate is the percentage of evaluated control-resource pairs that pass. There is no severity weighting. Missing inventory is never a passing evaluation. Any reported collection error withholds the score. The controls page is a catalog, not an assertion that every control applied. The comparison pairs control ID and resource identifier in the same account and region. A verified fix requires an observed failure followed by a pass. Disappearing resources are counted separately. A newly observed failure may be a new resource or previously missing data.

This is a point-in-time configuration review. It does not test reachability, compute effective IAM access, assess inline or AWS-managed policies, check object ACLs, or establish compliance. Rootless Organizations member accounts, organization-wide restrictions and cluster-level database settings may need manual interpretation. Regional completeness depends on AWS inventory visibility. Use one scan per region. No changes are made to AWS resources. API calls may incur AWS charges.

## Hosted scans

The public interface works without any server secrets. Hosting an account connection is optional and intended for a single owner. The server refuses scans when unconfigured or outside production.

1. Deploy this repository as a Vite project with Vercel Functions. Select the **team** OIDC issuer mode. Follow [Vercel's AWS instructions](https://vercel.com/docs/oidc/aws) to register the team issuer and audience in IAM.
2. Create an AWS IAM role with the [trust template](docs/trust-policy.json). Replace every placeholder with your own AWS account ID, team slug and Vercel project name. Verify the exact issuer, audience and production subject. Never grant trust to a project you do not control. Attach only the supplied [read-only policy](public/read-only-policy.json).
3. Generate a random token with `openssl rand -hex 32`. Keep it in a password manager. Set **Production-only** Vercel variables `SENTINEL_SCAN_TOKEN` (sensitive), `SENTINEL_ROLE_ARN` and `SENTINEL_REGION`. Redeploy. Restrict project membership, review changes to the production branch and configure firewall limits for POST requests to /api/scan.
4. Select **Start scan → Hosted scan** and enter the workspace token. The endpoint accepts no user-provided target, assumes the configured role via Vercel OIDC for 15 minutes, checks the account and returns a non-cacheable report. Rotate the token and redeploy to revoke access. Disable trust in AWS to stop all new role sessions, including those from older deployments.

## Architecture and data handling

```mermaid
flowchart LR
 A[AWS APIs] -->|Read-only metadata| B[Python collector]
 B -->|Private JSON| C[Browser]
 D[Owner with scan token] --> E[Vercel Python function]
 E -->|OIDC| F[AWS STS]
 F -->|Temporary credentials| E
 E -->|Same collector and report format| C
 C --> G[Optional browser history]
 C --> H[CSV or JSON export]
```

Reports include account and resource identifiers. Treat them as sensitive. The browser does not upload imported reports. History is optional, local to the origin and browser profile, unencrypted, and limited to 20 snapshots within browser quota. Clear it via Scan history before leaving a shared device. Reports are validated for structure, not authenticity. Only rely on reports from trusted sources. The browser accepts up to 16 MiB and 50,000 records. Hosted scans have a shorter time and record budget and return partial results when possible. Use the local scanner for larger accounts. See the [threat model](docs/security.md).

## Development

Use Node 24 and Python 3.12 or later. Commands below assume a POSIX shell.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
npm ci
npm run check
npm run dev
```

Vite serves the client and the downloadable scanner locally. The hosted function needs Vercel and a production trust relationship. Unit tests use isolated SDK responses, with no live cloud credentials. For browser verification run `npx playwright install chromium --only-shell`, start `npm run preview -- --host 127.0.0.1` after building, then run `node tests/browser.cjs` in another terminal. GitHub Actions repeats these checks and captures desktop and mobile layouts before any test data is imported.
