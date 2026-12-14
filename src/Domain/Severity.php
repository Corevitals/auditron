<?php

/**
 * Domain <<projectversion>>
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: Severity.php
 * Created: Monday, December 14th 2026
 * -----
 * Last Modified: Monday December 14th 2026 6:10 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Domain;

enum Severity: string
{
    case CRITICAL = 'critical';
    case HIGH     = 'high';
    case MEDIUM   = 'medium';
    case LOW      = 'low';
    case INFO     = 'info';
}
