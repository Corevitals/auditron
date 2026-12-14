<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: DebugModeCheck.php
 * Created: Sunday, June 28th 2026
 * -----
 * Last Modified: Monday December 14th 2026 6:07 pm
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

final class DebugModeCheck extends AbstractCheck
{
    public function getName(): string
    {
        return 'Production Environment & Debug Mode Check';
    }

    public function getDescription(): string
    {
        return 'Ensures that APP_ENV is not set to dev and APP_DEBUG is disabled in local environment files.';
    }

    public function run(): CheckResult
    {
        $projectRoot = getcwd();
        $envFiles = ['.env', '.env.local'];
        $violations = [];

        foreach ($envFiles as $file) {
            $filePath = $projectRoot . DIRECTORY_SEPARATOR . $file;

            if (!file_exists($filePath)) {
                continue;
            }

            $contents = file_get_contents($filePath);

            if ($contents === false) {
                $violations[] = new Finding(
                    'AUD-DEBUG-001', Severity::INFO,
                    sprintf('Unable to read %s to verify environment variables.', $file),
                    file: $file,
                    remediation: 'Check file read permissions.',
                );
                continue;
            }

            // Check for explicit dev environment
            if (preg_match('/^APP_ENV=(dev|test)\b/m', $contents)) {
                $violations[] = new Finding(
                    'AUD-DEBUG-002', Severity::MEDIUM,
                    sprintf('Found non-production APP_ENV in %s', $file),
                    confidence: Confidence::MEDIUM,
                    file: $file,
                    remediation: 'Verify the deployed APP_ENV value.',
                );
            }

            // Check for debug mode being enabled
            if (preg_match('/^APP_DEBUG=(1|true)\b/i', $contents)) {
                $violations[] = new Finding(
                    'AUD-DEBUG-003', Severity::HIGH,
                    sprintf('Found active APP_DEBUG in %s', $file),
                    confidence: Confidence::MEDIUM,
                    file: $file,
                    remediation: 'Disable APP_DEBUG in production.',
                );
            }
        }

        if (!empty($violations)) {
            return $this->fail($violations);
        }

        return $this->pass(['No debug configurations found in environment files.']);
    }
}
