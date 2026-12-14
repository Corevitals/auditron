<?php

declare(strict_types=1);

namespace Corevitals\Auditron\Tests;

use Corevitals\Auditron\Command\RunChecksCommand;
use Corevitals\Auditron\Contract\CheckInterface;
use Corevitals\Auditron\Domain\CheckResult;
use Corevitals\Auditron\Domain\CheckStatus;
use Corevitals\Auditron\Domain\Confidence;
use Corevitals\Auditron\Domain\Finding;
use Corevitals\Auditron\Domain\Severity;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Tester\CommandTester;

final class JsonReportingTest extends TestCase
{
    private function command(CheckResult ...$results): CommandTester
    {
        $checks = [];
        foreach ($results as $result) {
            $check = $this->createStub(CheckInterface::class);
            $check->method('run')->willReturn($result);
            $checks[] = $check;
        }

        return new CommandTester(new RunChecksCommand($checks));
    }

    public function testJsonKeepsFullMetadataAndSeparatesChecksFromFindings(): void
    {
        $finding = new Finding(
            'AUD-TEST-001', Severity::HIGH, '<info>literal</info> "quoted"',
            Confidence::MEDIUM, 'src/Test.php', 12, 'Review', 'https://example.org/', 'CWE-209',
        );
        $tester = $this->command(
            new CheckResult('First', CheckStatus::FAILED, [$finding, new Finding('AUD-TEST-002', Severity::LOW, 'Review')]),
            new CheckResult('Second', CheckStatus::SKIPPED, ['Missing file']),
        );
        self::assertSame(1, $tester->execute(
            ['--format' => 'json', '--env' => 'test'],
            ['decorated' => true, 'verbosity' => OutputInterface::VERBOSITY_VERBOSE],
        ));
        $report = json_decode($tester->getDisplay(), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame(1, $report['schemaVersion']);
        self::assertSame('test', $report['environment']);
        self::assertSame(2, $report['summary']['totalChecks']);
        self::assertSame(['passed' => 0, 'failed' => 1, 'warning' => 0, 'skipped' => 1], $report['summary']['byStatus']);
        self::assertSame(2, $report['summary']['totalFindings']);
        self::assertSame(['critical' => 0, 'high' => 1, 'medium' => 0, 'low' => 1, 'info' => 0], $report['summary']['bySeverity']);
        self::assertSame('First', $report['checks'][0]['checkName']);
        self::assertSame('failed', $report['checks'][0]['status']);
        self::assertSame([
            'ruleId' => 'AUD-TEST-001', 'severity' => 'high', 'message' => $finding->message,
            'confidence' => 'medium', 'file' => 'src/Test.php', 'line' => 12,
            'remediation' => 'Review', 'documentationUrl' => 'https://example.org/', 'cwe' => 'CWE-209',
        ], $report['checks'][0]['findings'][0]);
        self::assertSame([], $report['checks'][1]['findings']);
        self::assertSame(['Missing file'], $report['checks'][1]['messages']);
    }

    public function testWarningsKeepSuccessfulExitAndInvalidBytesAreReplaced(): void
    {
        $tester = $this->command(
            new CheckResult('First', CheckStatus::WARNING, ["invalid\xff"]),
            new CheckResult('Second', CheckStatus::PASSED),
        );
        self::assertSame(0, $tester->execute(['--format' => 'json']));
        $report = json_decode($tester->getDisplay(), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('prod', $report['environment']);
        self::assertSame(1, $report['summary']['byStatus']['warning']);
        self::assertSame("invalid\u{FFFD}", $report['checks'][0]['findings'][0]['message']);
    }

    public function testInvalidOptions(): void
    {
        $tester = $this->command();
        self::assertSame(2, $tester->execute(['--format' => 'xml']));
        self::assertStringContainsString('Unsupported report format', $tester->getDisplay());
        self::assertSame(2, $tester->execute(['--format' => 'json', '--env' => '../prod']));
        self::assertArrayHasKey('error', json_decode($tester->getDisplay(), true, flags: JSON_THROW_ON_ERROR));
    }
}
