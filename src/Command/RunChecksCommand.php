<?php

/**
 * Auditron v1.0.0
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: RunChecksCommand.php
 * Created: Sunday, June 28th 2026
 * -----
 * Last Modified: Monday December 14th 2026 6:09 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Command;

use Corevitals\Auditron\Check\AbstractConfigCheck;
use Corevitals\Auditron\Config\SymfonyConfigResolver;
use Corevitals\Auditron\Contract\CheckInterface;
use Corevitals\Auditron\Domain\CheckStatus;
use Corevitals\Auditron\Domain\Finding;
use Corevitals\Auditron\Domain\Severity;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(
    name: 'auditron:scan',
    description: 'Runs the full suite of security and compliance audits.'
)]
final class RunChecksCommand extends Command
{
    /** @param iterable<CheckInterface> $checks */
    public function __construct(private readonly iterable $checks) { parent::__construct(); }

    protected function configure(): void
    {
        $this->addOption('format', null, InputOption::VALUE_REQUIRED, 'Report format (text or json)', 'text');
        $this->addOption('env', null, InputOption::VALUE_REQUIRED, 'Symfony configuration environment', 'prod');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $format = $input->getOption('format');
        if (!in_array($format, ['text', 'json'], true)) {
            $io->error('Unsupported report format. Use --format=text or --format=json.');
            return Command::INVALID;
        }

        $json = $format === 'json';
        try {
            $resolver = new SymfonyConfigResolver(getcwd(), $input->getOption('env'));
        } catch (\InvalidArgumentException $e) {
            if ($json) {
                $this->writeJson($output, ['schemaVersion' => 1, 'error' => $e->getMessage()]);
            } else {
                $io->error($e->getMessage());
            }

            return Command::INVALID;
        }

        if (!$json) {
            $io->writeln("Scanning Symfony application (configuration: $resolver->environment)...");
            $io->newLine();
        }

        $results = [];
        $counts = array_fill_keys(array_column(Severity::cases(), 'value'), 0);
        $stats = ['passed' => 0, 'failed' => 0, 'warning' => 0, 'skipped' => 0];

        foreach ($this->checks as $check) {
            $result = $check instanceof AbstractConfigCheck ? $check->runWithConfig($resolver) : $check->run();
            $results[] = $result;
            $stats[$result->status->value]++;

            foreach ($result->findings as $finding) {
                ++$counts[$finding->severity->value];
            }

            if (!$json) {
                $symbol = $this->getSymbol($result->status);
                $io->writeln(sprintf(' %s %s', $symbol, $check->getName()));
            }
        }

        $exitCode = $stats['failed'] > 0 ? Command::FAILURE : Command::SUCCESS;
        if ($json) {
            $this->writeJson($output, [
                'schemaVersion' => 1,
                'environment' => $resolver->environment,
                'summary' => [
                    'totalChecks' => count($results),
                    'byStatus' => $stats,
                    'totalFindings' => array_sum($counts),
                    'bySeverity' => $counts,
                ],
                'checks' => $results,
            ]);

            return $exitCode;
        }

        $io->newLine();
        $io->writeln('Scan completed.');
        $io->newLine();

        $io->text(sprintf(
            '%d checks performed | %d passed | %d warnings | %d failed | %d skipped',
            count($results),
            $stats['passed'],
            $stats['warning'],
            $stats['failed'],
            $stats['skipped'],
        ));
        $summary = [];
        foreach ($counts as $level => $count) {
            $summary[] = "$count $level";
        }
        $io->text(sprintf('%d findings | %s', array_sum($counts), implode(' | ', $summary)));

        foreach ($results as $result) {
            if ($result->findings) {
                $io->section($result->checkName);
                foreach ($result->findings as $finding) {
                    $this->renderFinding($io, $finding);
                }
            }
        }

        return $exitCode;
    }

    private function writeJson(OutputInterface $output, array $report): void
    {
        $output->writeln(json_encode(
            $report,
            JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES,
        ), OutputInterface::OUTPUT_RAW);
    }

    private function renderFinding(SymfonyStyle $io, Finding $finding): void
    {
        $io->writeln(sprintf(
            '  <options=bold>[%s] %s</>  (%s confidence)',
            strtoupper($finding->severity->value),
            OutputFormatter::escape($finding->ruleId),
            $finding->confidence->value,
        ));
        $io->writeln('  ' . OutputFormatter::escape($finding->message));
        if ($finding->remediation !== null) {
            $io->writeln('  <info>Fix</info>  ' . OutputFormatter::escape($finding->remediation));
        }
        if ($io->isVerbose()) {
            $location = $finding->file;
            if ($location !== null && $finding->line !== null) {
                $location .= ':' . $finding->line;
            }
            $details = array_filter([$location, $finding->cwe, $finding->documentationUrl]);
            if ($details) {
                $io->writeln('  ' . OutputFormatter::escape(implode(' | ', $details)));
            }
        }
        $io->newLine();
    }

    private function getSymbol(CheckStatus $status): string
    {
        return match ($status) {
            CheckStatus::PASSED  => '[<fg=green>✔</>]',
            CheckStatus::WARNING => '[<comment>⚠</comment>]',
            CheckStatus::FAILED  => '[<fg=red>✘</>]',
            CheckStatus::SKIPPED => '[<fg=gray>–</>]',
        };
    }
}
