<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: EnvVarSecurityCheck.php
 * Created: Sunday, June 28th 2026
 * -----
 * Last Modified: Monday December 14th 2026 6:08 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Check;

use Corevitals\Auditron\Domain\CheckResult;
use Corevitals\Auditron\Domain\Confidence;
use Corevitals\Auditron\Domain\Finding;
use Corevitals\Auditron\Domain\Severity;

final class EnvVarSecurityCheck extends AbstractCheck
{
    public function getName(): string
    {
        return 'Environment Variable Configuration Audit';
    }

    public function getDescription(): string
    {
        return 'Scans environment files (.env, .env.local) for insecure default values, compromised secrets, and wildcard CORS configurations.';
    }

    public function run(): CheckResult
    {
        $projectRoot = getcwd();
        $envFiles    = ['.env', '.env.local'];
        $violations  = [];

        foreach ($envFiles as $fileName) {
            $filePath = $projectRoot . DIRECTORY_SEPARATOR . $fileName;

            if (!file_exists($filePath)) {
                continue;
            }

            $contents = file_get_contents($filePath);

            if ($contents === false) {
                $violations[] = new Finding(
                    'AUD-ENV-001', Severity::INFO,
                    sprintf('Unable to read %s to verify variables.', $fileName),
                    file: $fileName,
                    remediation: 'Check file read permissions.',
                );
                continue;
            }

            // Audit APP_SECRET for the Symfony default or empty strings
            if (preg_match('/^APP_SECRET=[\'"]?ThisTokenIsNotSoSecretChangeIt[\'"]?/m', $contents)
                || preg_match('/^APP_SECRET=[\'"]{0,2}$/m', $contents)
                || preg_match('/^APP_SECRET=\s*$/m', $contents)
            ) {
                $violations[] = new Finding(
                    'AUD-ENV-002', Severity::CRITICAL,
                    sprintf(
                        'The APP_SECRET in %s is using a default, empty, or blank value. It must be a unique, cryptographically secure string.',
                        $fileName
                    ),
                    file: $fileName,
                    remediation: 'Generate a unique APP_SECRET for this deployment.',
                );
            }

            // Extract the value to perform structural validation
            if (preg_match('/^APP_SECRET=[\'"]?([^\s\'"]+)[\'"]?/m', $contents, $matches)) {
                $secret = $matches[1];

                // Check length
                if (strlen($secret) < 32) {
                    $violations[] = new Finding(
                        'AUD-ENV-003', Severity::HIGH,
                        sprintf(
                            'The APP_SECRET in %s is too short (less than %d characters). Use a longer, cryptographically secure string.',
                            $fileName,
                            32
                        ),
                        file: $fileName,
                        remediation: 'Replace APP_SECRET with a longer random value.',
                    );
                }

                // Check for character complexity (ensure it's not just a simple word)
                // This regex ensures it contains at least one number and one letter, or meets higher entropy requirements
                if (!preg_match('/[a-zA-Z]/', $secret) || !preg_match('/[0-9]/', $secret)) {
                    $violations[] = new Finding(
                        'AUD-ENV-004', Severity::LOW,
                        sprintf(
                            'The APP_SECRET in %s lacks sufficient complexity (should contain both letters and numbers).',
                            $fileName
                        ),
                        confidence: Confidence::LOW,
                        file: $fileName,
                        remediation: 'Verify how APP_SECRET was generated.',
                    );
                }
            }

            // Audit DATABASE_URL for dangerous default credentials (e.g., root:@, postgres:postgres@)
            if (preg_match('/^DATABASE_URL=.*:\/\/(root|admin|postgres):(root|admin|postgres|password)?@/im', $contents)
                || preg_match('/^DATABASE_URL=.*:\/\/(root|postgres)@/im', $contents)
            ) {
                $violations[] = new Finding(
                    'AUD-ENV-005', Severity::HIGH,
                    sprintf(
                        'Found weak or default database credentials in %s. Do not use local defaults in committed configuration.',
                        $fileName
                    ),
                    confidence: Confidence::MEDIUM,
                    file: $fileName,
                    remediation: 'Replace default database credentials.',
                );
            }

            // Audit CORS_ALLOW_ORIGIN for global wildcards
            if (preg_match('/^CORS_ALLOW_ORIGIN=[\'"]?\*[\'"]?/m', $contents)) {
                $violations[] = new Finding(
                    'AUD-ENV-006', Severity::MEDIUM,
                    sprintf(
                        'Found wildcard CORS_ALLOW_ORIGIN (*) in %s. This permits any external domain to make cross-site requests to your API.',
                        $fileName
                    ),
                    confidence: Confidence::MEDIUM,
                    file: $fileName,
                    remediation: 'Restrict allowed origins to trusted clients.',
                );
            }
        }

        if (!empty($violations)) {
            return $this->fail($violations);
        }

        return $this->pass(['Environment variables are free of known insecure defaults.']);
    }
}
