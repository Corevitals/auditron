<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: WeakPasswordHashersCheck.php
 * Created: Sunday, June 28th 2026
 * -----
 * Last Modified: Monday December 14th 2026 6:09 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Check;

use Corevitals\Auditron\Domain\CheckResult;
use Corevitals\Auditron\Domain\Finding;
use Corevitals\Auditron\Domain\Severity;

final class WeakPasswordHashersCheck extends AbstractConfigCheck
{
    protected const SECTION  = 'security';
    protected const SETTINGS = ['password_hashers'];

    /**
     * A list of cryptographically broken or insecure hashing algorithms.
     */
    private const WEAK_ALGORITHMS = [
        'md5',
        'sha1',
        'plaintext',
    ];

    public function getName(): string
    {
        return 'Weak Password Hashers Audit';
    }

    public function getDescription(): string
    {
        return 'Scans security configuration to ensure no deprecated or cryptographically weak password hashing algorithms are in use.';
    }

    protected function inspect(array $security): CheckResult
    {
        $hashers = $security['password_hashers'] ?? [];

        if (self::isDynamic($hashers)) {
            // AbstractConfigCheck emits the unresolved setting finding.
            return $this->skip();
        }

        if (! is_array($hashers)) {
            return $this->fail([new Finding(
                'AUD-HASH-003', Severity::INFO, 'Expected password_hashers to be a mapping.',
            )]);
        }

        if (empty($hashers)) {
            return $this->pass(['No password hashers are explicitly configured.']);
        }

        $violations = [];

        foreach ($hashers as $class => $config) {
            $algorithm = null;

            // Symfony allows hashers to be defined as a simple string or a detailed array
            if (is_string($config)) {
                $algorithm = strtolower($config);
            } elseif (is_array($config) && is_string($config['algorithm'] ?? null)) {
                $algorithm = strtolower((string) $config['algorithm']);
            }

            if ($algorithm !== null && in_array($algorithm, self::WEAK_ALGORITHMS, true)) {
                $violations[] = new Finding(
                    'AUD-HASH-001', Severity::HIGH,
                    sprintf(
                        'The entity/interface "%s" is configured to use the weak hashing algorithm "%s". Expected "auto", "sodium", or "argon2id".',
                        $class,
                        $algorithm
                    ),
                    cwe: 'CWE-916',
                    documentationUrl: 'https://symfony.com/doc/current/security/passwords.html',
                    remediation: 'Use the auto password hasher and migrate existing hashes.',
                );
            }
        }

        if (! empty($violations)) {
            return $this->fail($violations);
        }

        return $this->pass(['All configured password hashers use strong algorithms.']);
    }
}
