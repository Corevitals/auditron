<?php

/**
 * Domain <<projectversion>>
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: Confidence.php
 * Created: Monday, December 14th 2026
 * -----
 * Last Modified: Monday December 14th 2026 6:09 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Domain;

enum Confidence: string
{
    case HIGH = 'high';
    case MEDIUM = 'medium';
    case LOW = 'low';
}
