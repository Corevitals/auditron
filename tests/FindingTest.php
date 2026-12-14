<?php

declare(strict_types=1);

namespace Corevitals\Auditron\Tests;

use Corevitals\Auditron\Domain\CheckResult;
use Corevitals\Auditron\Domain\CheckStatus;
use Corevitals\Auditron\Domain\Confidence;
use Corevitals\Auditron\Domain\Finding;
use Corevitals\Auditron\Domain\Severity;
use PHPUnit\Framework\TestCase;

final class FindingTest extends TestCase
{
    public function testStatusControlsSuccessIndependentlyOfSeverity(): void
    {
        $finding = new Finding('AUD-TEST-001', Severity::INFO, 'Incomplete scan');
        $result = new CheckResult('Example', CheckStatus::FAILED, [$finding]);
        self::assertFalse($result->isSuccessful());
        self::assertSame([$finding], $result->findings);
        self::assertSame(['Incomplete scan'], $result->messages);
    }

    public function testLegacyMessagesRemainAvailable(): void
    {
        $warning = new CheckResult('Example', CheckStatus::WARNING, ['Review']);
        self::assertTrue($warning->isSuccessful());
        self::assertSame(['Review'], $warning->messages);
        self::assertSame(Confidence::LOW, $warning->findings[0]->confidence);
        self::assertSame('Review', $warning->findings[0]->message);
        foreach ([CheckStatus::PASSED, CheckStatus::SKIPPED] as $status) {
            self::assertSame([], (new CheckResult('Example', $status, ['Context']))->findings);
        }
    }
}
