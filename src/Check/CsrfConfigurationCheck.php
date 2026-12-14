<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: CsrfConfigurationCheck.php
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

final class CsrfConfigurationCheck extends AbstractConfigCheck
{
    protected const SECTION  = 'framework';
    protected const SETTINGS = ['csrf_protection'];

    public function getName(): string
    {
        return 'CSRF Configuration Audit';
    }

    public function getDescription(): string
    {
        return 'Scans framework configuration to detect explicitly disabled global CSRF protection.';
    }

    protected function inspect(array $framework): CheckResult
    {
        $violations = [];

        // Audit Global CSRF Protection
        $csrf = $framework['csrf_protection'] ?? null;

        // In Symfony, this can be a boolean `false` or an array `['enabled' => false]`
        if ($csrf === false || (is_array($csrf) && isset($csrf['enabled']) && $csrf['enabled'] === false)) {
            $violations[] = new Finding(
                'AUD-CSRF-001', Severity::HIGH,
                'Global CSRF protection is explicitly disabled in framework configuration.',
                cwe: 'CWE-352',
                documentationUrl: 'https://symfony.com/doc/current/security/csrf.html',
                remediation: 'Enable framework.csrf_protection for session-backed forms.',
            );
        }

        if (! empty($violations)) {
            return $this->fail($violations);
        }

        return $this->pass(['Global CSRF protection is not explicitly disabled.']);
    }
}
