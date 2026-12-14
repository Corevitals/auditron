# Auditron

> **Tomorrow's Security... Today.**

Auditron is a security inspection unit for Symfony applications. It scans your project for common security issues, insecure configurations, and development mistakes before they become production incidents.

Designed specifically for the Symfony ecosystem, Auditron provides fast, actionable security checks without requiring a running application.

## Features

Auditron runs 15 checks. See the [changelog](CHANGELOG.md) for changes in v1.1.0.

| Check                              | Description                                                                                            |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------ |
| **Autoload Files**                 | Detects Composer autoloaded files that execute automatically and may introduce unnecessary risk.       |
| **Composer Security**              | Runs Composer audit against locked dependencies.                             |
| **CSRF Configuration**             | Flags explicitly disabled global CSRF protection.                                                  |
| **Debug Mode** | Checks for development settings in `.env` and `.env.local`. |
| **Firewall and Access Control** | Reviews login CSRF settings, API session policies and access rules. |
| **Environment Variable Security**  | Detects insecure handling of environment variables and sensitive configuration.                        |
| **Exception Leak Detection**       | Identifies configurations that may expose stack traces or internal application details.                |
| **File Permissions**               | Checks for insecure permissions on application files and directories.                                  |
| **Forbidden Functions**            | Detects usage of dangerous PHP functions such as `exec()`, `shell_exec()`, and `var_dump()`. |
| **.gitignore Security**            | Verifies that sensitive files are excluded from version control.                                       |
| **Hardcoded Secrets**              | Searches for API keys, passwords, tokens, private keys, and other embedded secrets.                    |
| **Insecure Deserialization**       | Detects potentially dangerous unserialization patterns.                                                |
| **Sensitive Information Exposure** | Flags runtime INI changes and possible logging of sensitive data.                          |
| **Session Cookie Security**        | Verifies secure cookie flags such as `Secure`, `HttpOnly`, and `SameSite`.                             |
| **Weak Password Hashers**          | Detects insecure password hashing algorithms and outdated hasher configuration.                        |

Additional security checks will be added over time.

---

## Installation

Auditron requires PHP 8.2 or later, Composer 2.2 or later, and Symfony components from the 6.x or 7.x series. The dependency check also needs a Composer CLI on your PATH that supports `composer audit --locked`.

From the root of your Symfony project, install Auditron as a development dependency.

```bash
composer require --dev corevitals/auditron:^1.1
```

Composer normally installs the launcher in `vendor/bin`. On macOS or Linux, create a project-local link once so you can run `php bin/auditron`. Skip this step if Composer already installs binaries in `bin` or you are working in the Auditron repository.

```bash
mkdir -p bin
ln -s ../vendor/bin/auditron bin/auditron
```

Keep the relative link in version control if teammates and CI should use the same command. If your project uses a custom Composer binary directory, adjust the link target accordingly. On systems without symlink support, create `bin/auditron` with this PHP launcher for the default Composer layout.

```php
<?php
require __DIR__ . '/../vendor/bin/auditron';
```

## Usage

Run Auditron from the root of your Symfony project.

```bash
php bin/auditron
php bin/auditron --version
php bin/auditron --help
```

The version comes from Composer's installed package metadata. A source checkout can display a development branch name.

### JSON reporting

Text is the default. To save a machine-readable report from the project root, redirect standard output.

```bash
php bin/auditron --env=prod --format=json > auditron-report.json
```

The report is a single JSON object with `schemaVersion` (currently `1`), `environment`, `summary`, and `checks`. The summary contains `totalChecks`, `byStatus`, `totalFindings`, and `bySeverity`. Each check includes `checkName`, `status`, `messages`, and `findings`. Findings include all available metadata regardless of verbosity. Missing optional fields are `null`.

To list high and critical findings with jq, run

```bash
jq '.checks[].findings[] | select(.severity == "high" or .severity == "critical")' auditron-report.json
```

A failed check still produces a complete report and returns exit code 1. In CI, collect the report even when the scan fails. An invalid environment returns exit code 2 with a JSON `error` instead of a scan report.

### Symfony configuration environment

Auditron defaults to `prod`. Select another environment from the project root with `php bin/auditron --env=test`.

The CSRF, session cookie, firewall, and password hasher checks share one configuration snapshot. The option applies only to these checks. It does not change the process environment or the separate dotenv checks.

Auditron reads YAML in this order, following Symfony's [configuration conventions](https://symfony.com/doc/7.4/configuration.html).

1. Files directly in `config/packages/`, sorted by name
2. Files in `config/packages/<env>/`
3. `config/services.yaml` and `config/services_<env>.yaml`

Within each file, local imports load first, followed by base settings and then the matching `when@<env>` block. Later scalar values override earlier ones. Mappings merge recursively and lists such as `access_control` append in order.

This is a static approximation. Auditron does not boot the kernel, execute PHP configuration, read runtime secrets, or reproduce bundle-specific normalization and defaults. Unsupported files such as PHP and XML, unresolved imports, and dynamic settings in inspected sections produce warnings. Malformed YAML, circular imports, and missing required import files fail the configuration checks.

### Findings and severity

A check can produce several findings. Each has a stable rule ID, a message, a severity (critical, high, medium, low, or info), and a confidence level (high, medium, or low). Severity describes impact. Confidence describes how certain the scanner is about the match.

Run `php bin/auditron -v` to include available file locations, CWE references, and documentation links. Merged configuration may have no single source location.

```text
15 checks performed | 11 passed | 0 warnings | 1 failed | 3 skipped
2 findings | 0 critical | 1 high | 0 medium | 1 low | 0 info

Session Cookie Flags Audit
--------------------------

  [HIGH] AUD-COOKIE-001  (high confidence)
  Session cookie_httponly is explicitly set to false, exposing the session to XSS attacks via JavaScript.
  Fix  Enable cookie_httponly.
  CWE-1004
```

Exit status follows check outcomes. Any failed check returns exit code 1, including failures that prevent a check from running. Warnings alone return 0. Composer advisories without a recognized severity default to medium.

For custom checks, pass `Finding` objects to `fail()` or `warning()`. Read `CheckResult::$findings` for structured data or `CheckResult::$messages` for plain text. Legacy failure and warning strings receive the fallback ID `AUD-LEGACY-001` with low confidence.

---

## Philosophy

Auditron focuses on practical security issues that are easy to overlook during development.

Rather than acting as a full-fledged static analyzer, it concentrates on Symfony-specific security best practices, secure configuration, and common application vulnerabilities.

The goal is simple:

> Find security problems before attackers do.

---

## Roadmap

Future inspections may include:

* Security headers
* Trusted proxies validation
* CORS configuration
* Doctrine entity security
* File upload validation
* Security voter analysis
* Access control verification
* Secret manager detection
* Docker and container security
* CI/CD security validation

---

## Contributing

Contributions are welcome.

Ideas for additional security checks, bug reports, and pull requests are encouraged.

Each security check is implemented as an independent class, making it easy to extend Auditron with new inspections.

---

## License

MIT License.
