<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: InsecureDeserializationCheck.php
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
use Symfony\Component\Finder\Finder;

final class InsecureDeserializationCheck extends AbstractCheck
{
    public function getName(): string
    {
        return 'Insecure Deserialization Audit';
    }

    public function getDescription(): string
    {
        return 'Scans for dangerous use of unserialize() on potentially untrusted input.';
    }

    public function run(): CheckResult
    {
        $srcPath = getcwd() . DIRECTORY_SEPARATOR . 'src';
        if (!is_dir($srcPath)) {
            return $this->skip(['The "src/" directory does not exist. Static analysis skipped.']);
        }

        $finder  = new Finder();
        $finder->files()->in($srcPath)->name('*.php');

        $violations = [];

        foreach ($finder as $file) {
            $contents = $file->getContents();
            $tokens   = token_get_all($contents);
            $filePath = 'src/' . $file->getRelativePathname();

            foreach ($tokens as $index => $token) {
                if (is_array($token) && $token[0] === T_STRING && strtolower($token[1]) === 'unserialize') {
                    // We found an unserialize call.
                    // Now, we verify if it is likely acting on user input.
                    // This is a heuristic: if we find references to common input sinks nearby.
                    $context = substr($contents, (int)$token[2], 200);

                    if (preg_match('/(\$this|\$_GET|\$_POST|\$_REQUEST|request->get|query->get)/i', $context)) {
                        $violations[] = new Finding(
                            'AUD-SERIAL-001', Severity::HIGH,
                            sprintf(
                                'Potential insecure use of unserialize() detected in %s on line %d. Avoid unserializing user-controlled input.',
                                $filePath,
                                $token[2]
                            ),
                            confidence: Confidence::MEDIUM,
                            file: $filePath, line: $token[2],
                            cwe: 'CWE-502',
                            remediation: 'Use JSON for untrusted data and avoid deserializing user input.',
                        );
                    }
                }
            }
        }

        if (!empty($violations)) {
            return $this->fail($violations);
        }

        return $this->pass(['No obvious insecure deserialization patterns detected.']);
    }
}
