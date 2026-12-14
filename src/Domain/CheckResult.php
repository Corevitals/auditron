<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: CheckResult.php
 * Created: Sunday, June 28th 2026
 * -----
 * Last Modified: Monday December 14th 2026 6:09 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Domain;

readonly class CheckResult
{
    /** @var list<string> */
    public array $messages;

    /** @var list<Finding> */
    public array $findings;

    /** @param list<string|Finding> $messages Legacy text or structured findings. */
    public function __construct(
        public string $checkName,
        public CheckStatus $status,
        array $messages = [],
    ) {
        $text = [];
        $findings = [];
        foreach ($messages as $message) {
            if ($message instanceof Finding) {
                $findings[] = $message;
                $text[] = $message->message;
            } else {
                $text[] = $message;
                if ($status === CheckStatus::FAILED || $status === CheckStatus::WARNING) {
                    $findings[] = new Finding(
                        'AUD-LEGACY-001',
                        $status === CheckStatus::FAILED ? Severity::HIGH : Severity::LOW,
                        $message,
                        Confidence::LOW,
                    );
                }
            }
        }
        $this->messages = $text;
        $this->findings = $findings;
    }

    /**
     * Determines if the check allows the overall audit to continue.
     * Warnings are considered successful but should be logged.
     */
    public function isSuccessful(): bool
    {
        return match ($this->status) {
            CheckStatus::PASSED,
            CheckStatus::WARNING,
            CheckStatus::SKIPPED => true,
            CheckStatus::FAILED  => false,
        };
    }
}
