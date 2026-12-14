<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: SessionCookieFlagsCheck.php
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

final class SessionCookieFlagsCheck extends AbstractConfigCheck
{
    protected const SECTION  = 'framework';
    protected const SETTINGS = ['session'];

    public function getName(): string
    {
        return 'Session Cookie Flags Audit';
    }

    public function getDescription(): string
    {
        return 'Scans framework configuration to ensure session cookies enforce HttpOnly, Secure, and SameSite policies to mitigate XSS and CSRF.';
    }

    protected function inspect(array $framework): CheckResult
    {
        $session = $framework['session'] ?? null;

        if (! is_array($session)) {
            return $this->skip(['No explicit session configuration found. Assuming secure framework defaults.']);
        }

        $violations = [];
        $warnings = [];

        // Audit HttpOnly Flag (Mitigates XSS session theft)
        $httpOnly = $session['cookie_httponly'] ?? null;
        if ($httpOnly === false) {
            $violations[] = new Finding(
                'AUD-COOKIE-001', Severity::HIGH,
                'Session cookie_httponly is explicitly set to false, exposing the session to XSS attacks via JavaScript.',
                cwe: 'CWE-1004',
                remediation: 'Enable cookie_httponly.',
            );
        }

        // Audit Secure Flag (Mitigates unencrypted transmission)
        $secure = $session['cookie_secure'] ?? null;
        if ($secure === false) {
            $violations[] = new Finding(
                'AUD-COOKIE-002', Severity::HIGH,
                'Session cookie_secure is explicitly set to false, allowing the session cookie to be transmitted over unencrypted HTTP.',
                cwe: 'CWE-614',
                remediation: 'Enable cookie_secure on HTTPS deployments.',
            );
        } elseif ($secure === 'auto') {
            $warnings[] = new Finding(
                'AUD-COOKIE-003', Severity::LOW,
                'Session cookie_secure is set to "auto". Ensure your load balancer/proxy correctly forwards X-Forwarded-Proto headers to avoid silent downgrades.',
                confidence: Confidence::MEDIUM,
                remediation: 'Verify HTTPS detection behind the proxy.',
            );
        }

        // Audit SameSite Policy (Mitigates CSRF)
        $sameSite = $session['cookie_samesite'] ?? null;
        if ($sameSite === null) {
            $violations[] = new Finding(
                'AUD-COOKIE-004', Severity::MEDIUM,
                'Session configuration does not explicitly define a cookie_samesite policy. Expected "lax" or "strict".',
                confidence: Confidence::MEDIUM,
                remediation: 'Set cookie_samesite to lax or strict.',
            );
        } elseif (!self::isDynamic($sameSite)) {
            $normalizedSameSite = strtolower((string) $sameSite);
            if (!in_array($normalizedSameSite, ['lax', 'strict', 'auto'], true)) {
                $violations[] = new Finding(
                    'AUD-COOKIE-005', Severity::MEDIUM,
                    sprintf(
                        'Session cookie_samesite is set to "%s", which leaves the application vulnerable to cross-site requests.',
                        $sameSite
                    ),
                    confidence: Confidence::MEDIUM,
                    remediation: 'Review cross-site cookie requirements and select lax or strict where possible.',
                );
            }
        }

        if (! empty($violations)) {
            return $this->fail([...$violations, ...$warnings]);
        }

        if (! empty($warnings)) {
            return $this->warning($warnings);
        }

        return $this->pass(['Session cookie flags (HttpOnly, Secure, SameSite) are securely configured.']);
    }
}
