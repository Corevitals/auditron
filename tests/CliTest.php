<?php

declare(strict_types=1);

namespace Corevitals\Auditron\Tests;

use Composer\InstalledVersions;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Process\Process;

final class CliTest extends TestCase
{
    public function testComposerProxyUsesHostAutoloaderAndInstalledVersion(): void
    {
        // Isolate the executable so a checkout's vendor directory cannot mask a broken proxy.
        $directory = sys_get_temp_dir() . '/auditron-cli-' . bin2hex(random_bytes(8));
        mkdir($directory . '/bin', 0700, true);
        $launcher = $directory . '/bin/auditron';
        try {
            copy(dirname(__DIR__) . '/bin/auditron', $launcher);
            $proxy = <<<'PHP'
$GLOBALS['_composer_autoload_path'] = array_pop($argv);
require 'bin/auditron';
PHP;
            $process = new Process([
                PHP_BINARY, '-r', $proxy, '--', '--version', dirname(__DIR__) . '/vendor/autoload.php',
            ], $directory);
            $process->mustRun();

            self::assertSame(
                'Auditron Symfony Security Checker ' . InstalledVersions::getPrettyVersion('corevitals/auditron'),
                trim($process->getOutput()),
            );
        } finally {
            unlink($launcher);
            rmdir($directory . '/bin');
            rmdir($directory);
        }
    }
}
