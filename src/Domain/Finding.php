<?php

/**
 * Domain <<projectversion>>
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: Finding.php
 * Created: Monday, December 14th 2026
 * -----
 * Last Modified: Monday December 14th 2026 6:10 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Domain;

final readonly class Finding
{
    public function __construct(
        public string $ruleId,
        public Severity $severity,
        public string $message,
        public Confidence $confidence    = Confidence::HIGH,
        public ?string $file             = null,
        public ?int $line                = null,
        public ?string $remediation      = null,
        public ?string $documentationUrl = null,
        public ?string $cwe              = null,
    ) {}
}
