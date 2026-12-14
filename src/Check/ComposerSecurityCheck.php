<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: ComposerSecurityCheck.php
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
use Corevitals\Auditron\Domain\Finding;
use Corevitals\Auditron\Domain\Severity;
use Symfony\Component\Process\Process;

final class ComposerSecurityCheck extends AbstractCheck
{
    public function getName(): string
    {
        return 'Composer Dependency Vulnerability Audit';
    }

    public function getDescription(): string
    {
        return 'Scans composer.lock for packages with known security vulnerabilities (CVEs) using the native audit engine.';
    }

    public function run(): CheckResult
    {
        $projectRoot = getcwd();

        if (!file_exists($projectRoot . DIRECTORY_SEPARATOR . 'composer.lock')) {
            return $this->skip(['No composer.lock found. Dependency audit skipped.']);
        }

        // Execute Composer's native audit command enforcing the lock file and requesting JSON output.
        $process = new Process(['composer', 'audit', '--format=json', '--locked']);
        $process->setWorkingDirectory($projectRoot);

        // Timeout is set to 60 seconds to allow for potential network latency when fetching the advisory database.
        $process->setTimeout(60.0);
        $process->run();

        // Composer writes the JSON output to STDOUT even if vulnerabilities (exit code > 0) are found.
        $output = $process->getOutput();

        // If STDOUT is empty but the process failed, Composer likely encountered a fatal error (e.g., missing binary).
        if ($output === '' && !$process->isSuccessful()) {
            return $this->fail([new Finding(
                'AUD-COMPOSER-002', Severity::INFO,
                'Composer audit failed to run.',
                remediation: 'Verify Composer is available and rerun composer audit --locked.',
            )]);
        }

        $decoded = json_decode($output, true);

        if (!is_array($decoded) || !array_key_exists('advisories', $decoded)) {
            return $this->fail([new Finding(
                'AUD-COMPOSER-003', Severity::INFO,
                'Failed to parse Composer audit JSON output.',
            )]);
        }

        if (empty($decoded['advisories'])) {
            return $this->pass(['No known vulnerabilities found in Composer dependencies.']);
        }

        $violations = [];
        foreach ($decoded['advisories'] as $package => $advisories) {
            foreach ($advisories as $advisory) {
                $identifier = $advisory['cve'] ?? $advisory['advisoryId'] ?? 'Unknown ID';
                $title      = $advisory['title'] ?? 'No description provided.';
                $link       = $advisory['link'] ?? '';

                $message = sprintf('[%s] %s: %s', $package, $identifier, $title);
                if ($link !== '') {
                    $message .= sprintf(' (%s)', $link);
                }

                $severity = Severity::tryFrom(strtolower((string) ($advisory['severity'] ?? '')));
                $violations[] = new Finding(
                    'AUD-COMPOSER-001', $severity ?? Severity::MEDIUM, $message,
                    file: 'composer.lock',
                    remediation: 'Review the advisory and upgrade to a patched release.',
                    documentationUrl: $link !== '' ? $link : null,
                );
            }
        }

        return $this->fail($violations);
    }
}
