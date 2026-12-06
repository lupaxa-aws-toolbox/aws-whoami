<p align="center">
  <a href="https://github.com/lupaxa-aws-toolbox">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/organisations/aws-toolbox/readme-logo.png" alt="AWS Toolbox" />
  </a>
</p>

<h1 align="center">AWS Whoami</h1>

Know who you are in AWS. Inspect the active identity, account, credential source, and session expiration from the terminal.

Know before you deploy. `aws-whoami` is the check that follows `aws-authenticate`: one establishes the session, the other verifies it. This tool only reads. It does not log in, write credentials, or renew a session.

Requires Python 3.11 or newer.

## Install

```bash
pip install lupaxa-aws-whoami
```

## Usage

```text
$ aws-whoami

AWS Session Identity
──────────────────────────────────────────────────
Account ID:      123456789012
Account Alias:   development
Identity Type:   Assumed Role
Role:            AdministratorAccess
Session:         developer@example.com
Profile:         development
Region:          eu-west-2
Source:          AWS SSO

Session Status:  ACTIVE
Expires At:      2026-11-30 17:30:00 UTC
Time Remaining:  2h 10m
──────────────────────────────────────────────────
```

Use the account check as a guard before a deploy:

```bash
aws-whoami --check-account 123456789012 && terraform apply
```

## Options

| Command                                      | Purpose                          |
| -------------------------------------------- | -------------------------------- |
| `aws-whoami`                                 | Display the current identity     |
| `aws-whoami --profile production`            | Inspect a specific profile       |
| `aws-whoami --all`                           | Inspect all configured profiles  |
| `aws-whoami --json`                          | Machine-readable output          |
| `aws-whoami --quiet`                         | Return status via the exit code  |
| `aws-whoami --arn`                           | Output only the identity ARN     |
| `aws-whoami --account`                       | Output only the account ID       |
| `aws-whoami --expires`                       | Output credential expiration     |
| `aws-whoami --check-account 123456789012`    | Verify the expected account      |

`--json`, `--quiet`, `--arn`, `--account`, and `--expires` are mutually exclusive. `--all` cannot be combined with `--profile`. With `--all`, a single-field option prints `profile`, then a tab, then the value.

## Exit Codes

| Code | Meaning                                                                                  |
| ---- | ---------------------------------------------------------------------------------------- |
| 0    | Every inspected session is active, and the account matches when `--check-account` is set |
| 1    | Credentials are missing, expired, or the lookup failed                                   |
| 2    | The account ID does not match `--check-account`                                          |

A lookup failure is reported as 1 even when `--check-account` is also set. Imminent expiry and root usage are warnings. They stay on exit code 0 while the session is still active.

## Credential Expiry

STS `GetCallerIdentity` does not return an expiration. The expiry is taken from the credential provider that supplied the keys. When that provider has no expiry, the report says `Unknown`.

A session that expires within 15 minutes is still `ACTIVE`, with a warning that names the time left.

## What it Does Not Do

`aws-whoami` does not prompt for authentication, modify shared credentials, or start a new session. Use [`aws-authenticate`](https://github.com/lupaxa-aws-toolbox/aws-authenticate) for that.

<a href="https://github.com/the-lupaxa-project">
  <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/components/footer-for-child-orgs.svg" alt="The Lupaxa Project Footer" width="100%" />
</a>
