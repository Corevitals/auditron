<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: InsecureFirewallCheck.php
 * Created: Sunday, June 28th 2026
 * -----
 * Last Modified: Monday December 28th 2026, 5:19 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com>)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Check;

use Corevitals\Auditron\Domain\CheckResult;

final class InsecureFirewallCheck extends AbstractConfigCheck
{
    protected const SECTION  = 'security';
    protected const SETTINGS = ['firewalls', 'access_control'];

    public function getName(): string
    {
        return 'Firewall and Access Control Audit';
    }

    public function getDescription(): string
    {
        return 'Scans security configuration for stateful APIs, disabled CSRF protection, and weak access controls.';
    }

    protected function inspect(array $security): CheckResult
    {
        $violations = [];

        // Audit Firewalls
        $firewalls      = $security['firewalls'] ?? [];
        $accessControls = $security['access_control'] ?? [];

        if (self::isDynamic($firewalls)) {
            $firewalls = [];
        }

        if (self::isDynamic($accessControls)) {
            $accessControls = [];
        }

        if (! is_array($firewalls) || !is_array($accessControls)) {
            return $this->fail(['Expected firewall and access control configuration to be arrays.']);
        }

        foreach ($firewalls as $name => $config) {
            if ($name === 'dev') {
                continue; // Standard dev firewall is ignored
            }

            // Verify API statelessness
            if (is_string($config['pattern'] ?? null) && str_contains($config['pattern'], '^/api')) {
                if (isset($config['stateless']) && $config['stateless'] === false) {
                    $violations[] = sprintf('Firewall "%s" governs API routes but is not strictly stateless (stateless: false).', $name);
                }
            }

            // Verify CSRF protection on form login
            if (isset($config['form_login'])) {
                if (isset($config['form_login']['enable_csrf']) && $config['form_login']['enable_csrf'] === false) {
                    $violations[] = sprintf('Firewall "%s" explicitly disables CSRF protection on form_login.', $name);
                }
            }
        }

        // Audit Access Controls
        foreach ($accessControls as $index => $ac) {
            $path = $ac['path'] ?? '';

            if (is_string($path) && $path !== '' && !self::isDynamic($path)) {
                // Verify strict regex boundaries
                if (!str_starts_with($path, '^')) {
                    $violations[] = sprintf(
                        'Access control rule #%d (path: "%s") lacks the ^ anchor, exposing unintended route matching.',
                        $index + 1,
                        $path
                    );
                }

                // Verify HTTPS enforcement on sensitive domains
                if (preg_match('/(profile|admin|account|billing|secure)/i', $path)) {
                    if (!self::isDynamic($ac['requires_channel'] ?? null) && ($ac['requires_channel'] ?? null) !== 'https') {
                        $violations[] = sprintf(
                            'Access control rule #%d (path: "%s") governs sensitive routes but does not enforce defense-in-depth (requires_channel: https).',
                            $index + 1,
                            $path
                        );
                    }
                }
            }
        }

        if (! empty($violations)) {
            return $this->fail($violations);
        }

        return $this->pass(['No firewall or access control violations found.']);
    }
}
