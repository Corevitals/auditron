<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: AutoloadFilesCheck.php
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

final class AutoloadFilesCheck extends AbstractCheck
{
    // Adjust these based on your project's specific "trusted" files
    private const WHITELIST = [
        'symfony/polyfill-*',
        'symfony/deprecation-contracts',
        'guzzlehttp/guzzle',
        'guzzlehttp/psr7',
        'guzzlehttp/promises',
        'ramsey/uuid',
        'ramsey/collection',
        'paragonie/random_compat',
        'paragonie/sodium_compat',
        'voku/portable-ascii',
        'composer/installers',
        'composer/semver',
        'swiftmailer/swiftmailer',
        'phpunit/php-timer',
        'phpunit/php-text-template',
        'webmozart/assert',
        'nesbot/carbon',
    ];

    public function getName(): string
    {
        return 'Composer Autoload Files Audit';
    }

    public function getDescription(): string
    {
        return 'Detects files registered in autoload.files that are not explicitly whitelisted, preventing unauthorized global execution of code.';
    }

    public function run(): CheckResult
    {
        $composerPath = getcwd() . DIRECTORY_SEPARATOR . 'composer.json';

        if (!file_exists($composerPath)) {
            return $this->skip(['composer.json not found in project root.']);
        }

        $composer = json_decode(file_get_contents($composerPath), true);

        // Extract files from both autoload and autoload-dev blocks
        $files = array_merge(
            $composer['autoload']['files'] ?? [],
            $composer['autoload-dev']['files'] ?? []
        );

        if (empty($files)) {
            return $this->pass(['No global autoload files detected in production or dev configurations.']);
        }

        $registeredFiles = $files;
        $unauthorized = [];

        foreach ($registeredFiles as $file) {
            if (!in_array($file, self::WHITELIST, true)) {
                $unauthorized[] = $file;
            }
        }

        if (!empty($unauthorized)) {
            return $this->fail(array_map(
                static fn (string $file) => new Finding(
                    'AUD-AUTOLOAD-001', Severity::LOW,
                    sprintf('Unapproved Composer autoload file "%s".', $file),
                    confidence: Confidence::MEDIUM,
                    file: 'composer.json',
                    remediation: 'Review global initialization and move suitable logic to PSR-4 classes.',
                ),
                $unauthorized,
            ));
        }

        return $this->pass(['All registered autoload files are within the security whitelist.']);
    }
}
