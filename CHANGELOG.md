# Changelog

## v1.1.0 — 2026-12-14

### Added

- Select Symfony configuration with `--env`. The default is `prod`. The resolver reads YAML imports, matching `when@<env>` blocks, and environment directories.
- Export a versioned JSON report with `php bin/auditron --format=json`.
- Inspect findings by rule ID, severity, and confidence. Use `-v` for available source locations, CWE references, and documentation links.

### Changed

- The terminal summary counts check outcomes and finding severities separately. A failed check still returns exit code 1. Warnings alone return 0.
- The CLI reads the installed version from Composer. Composer 2.2 or later is required for the binary proxy's autoloader support.

### Fixed

- The installed CLI loads the consuming project's Composer autoloader.
- Configuration warnings remain visible alongside failed checks.
- Source checks skip projects without a `src` directory.

### Upgrading

See the [installation instructions](README.md#installation) for the one-time launcher setup to run `php bin/auditron` with Composer's default binary directory. Existing projects with Composer binaries in `bin` need no additional launcher.

## v1.0.3

- Tagged the same source revision as v1.0.2.

## v1.0.2

- Expanded Symfony component compatibility, strengthened `APP_SECRET` checks, and updated the terminal report.

## v1.0.1

- Adjusted console formatting and added project ignore rules.

## v1.0.0

- Initial tagged release of the Symfony security scanner.
