# Auditron

> **Tomorrow's Security... Today.**

Auditron is a security inspection unit for Symfony applications. It scans your project for common security issues, insecure configurations, and development mistakes before they become production incidents.

Designed specifically for the Symfony ecosystem, Auditron provides fast, actionable security checks without requiring a running application.

## Features

Current inspections include:

| Check                              | Description                                                                                            |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------ |
| **Autoload Files**                 | Detects Composer autoloaded files that execute automatically and may introduce unnecessary risk.       |
| **Composer Security**              | Reviews Composer configuration for insecure settings and unsafe practices.                             |
| **CSRF Configuration**             | Ensures CSRF protection is enabled where appropriate.                                                  |
| **Environment Variable Security**  | Detects insecure handling of environment variables and sensitive configuration.                        |
| **Exception Leak Detection**       | Identifies configurations that may expose stack traces or internal application details.                |
| **File Permissions**               | Checks for insecure permissions on application files and directories.                                  |
| **Forbidden Functions**            | Detects usage of dangerous PHP functions such as `eval()`, `exec()`, `shell_exec()`, and similar APIs. |
| **.gitignore Security**            | Verifies that sensitive files are excluded from version control.                                       |
| **Hardcoded Secrets**              | Searches for API keys, passwords, tokens, private keys, and other embedded secrets.                    |
| **Insecure Deserialization**       | Detects potentially dangerous unserialization patterns.                                                |
| **Sensitive Information Exposure** | Finds files and configuration that may unintentionally expose sensitive data.                          |
| **Session Cookie Security**        | Verifies secure cookie flags such as `Secure`, `HttpOnly`, and `SameSite`.                             |
| **Weak Password Hashers**          | Detects insecure password hashing algorithms and outdated hasher configuration.                        |

Additional security checks will be added over time.

---

## Installation

Install via Composer:

```bash
composer require --dev corevitals/auditron
```

---

## Usage

Run Auditron from the root of your Symfony project:

```bash
php bin/auditron
```

### Symfony configuration environment

Auditron defaults to `prod`. Select another environment from the project root with `vendor/bin/auditron --env=test`.

The CSRF, session cookie, firewall, and password hasher checks share one configuration snapshot. The option applies only to these checks. It does not change the process environment or the separate dotenv checks.

Auditron reads YAML in this order, following Symfony's [configuration conventions](https://symfony.com/doc/7.4/configuration.html).

1. Files directly in `config/packages/`, sorted by name
2. Files in `config/packages/<env>/`
3. `config/services.yaml` and `config/services_<env>.yaml`

Within each file, local imports load first, followed by base settings and then the matching `when@<env>` block. Later scalar values override earlier ones. Mappings merge recursively and lists such as `access_control` append in order.

This is a static approximation. Auditron does not boot the kernel, execute PHP configuration, read runtime secrets, or reproduce bundle-specific normalization and defaults. Unsupported files such as PHP and XML, unresolved imports, and dynamic settings in inspected sections produce warnings. Malformed YAML, circular imports, and missing required import files fail the configuration checks.

Example:

```text
$ php bin/auditron

AUDITRON™ Security Inspection Unit v1.0

Scanning Symfony application...

✔ Composer Security
✔ CSRF Configuration
✔ Session Cookie Flags
⚠ Hardcoded Secrets
✔ Weak Password Hashers
✔ File Permissions

Scan completed.

13 checks performed
1 warning
0 critical issues
```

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
* Firewall configuration auditing
* Access control verification
* Dependency vulnerability integration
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
