<?php

/**
 * Check <<projectversion>>
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: AbstractConfigCheck.php
 * Created: Monday, December 14th 2026
 * -----
 * Last Modified: Monday December 14th 2026 6:07 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Check;

use Corevitals\Auditron\Config\SymfonyConfigResolver;
use Corevitals\Auditron\Domain\CheckResult;
use Corevitals\Auditron\Domain\Finding;
use Corevitals\Auditron\Domain\Severity;
use RuntimeException;

abstract class AbstractConfigCheck extends AbstractCheck
{
    protected const SECTION  = '';
    protected const SETTINGS = [];

    final public function run(): CheckResult
    {
        return $this->runWithConfig(new SymfonyConfigResolver(getcwd()));
    }

    final public function runWithConfig(SymfonyConfigResolver $resolver): CheckResult
    {
        try {
            $config = $resolver->resolve(static::SECTION);
        } catch (RuntimeException $e) {
            return $this->fail([new Finding(
                'AUD-CONFIG-001', Severity::INFO, $e->getMessage(),
                remediation: 'Correct the configuration and rerun the scan.',
            )]);
        }

        $warnings = array_map(
            static fn (string $message) => new Finding('AUD-CONFIG-002', Severity::INFO, $message),
            $resolver->warnings(),
        );
        if ($config === null) {
            return $warnings
                ? $this->warning($warnings)
                : $this->skip(['No ' . static::SECTION . ' configuration found.']);
        }

        foreach (static::SETTINGS as $key) {
            if (isset($config[$key]) && $this->containsDynamicValues($config[$key])) {
                $warnings[] = new Finding(
                    'AUD-CONFIG-003', Severity::INFO,
                    "Cannot fully resolve " . static::SECTION . ".$key statically.",
                    remediation: 'Verify the effective value in the target environment.',
                );
            }
        }
        $result = $this->inspect($config);
        if (!$warnings) {
            return $result;
        }

        $findings = [...$result->findings, ...$warnings];

        return $result->isSuccessful() ? $this->warning($findings) : $this->fail($findings);
    }

    protected static function isDynamic(mixed $value): bool
    {
        return is_object($value) || (is_string($value) && preg_match('/%[^%]+%/', $value));
    }

    private function containsDynamicValues(mixed $value): bool
    {
        if (is_array($value)) {
            foreach ($value as $item) {
                if ($this->containsDynamicValues($item)) {
                    return true;
                }
            }
        }

        return self::isDynamic($value);
    }

    abstract protected function inspect(array $config): CheckResult;
}
