<?php

/**
 * Auditron - Symfony Security Configuration Auditing Tool
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: SymfonyConfigResolverTest.php
 * Created: Monday, December 14th 2026
 * -----
 * Last Modified: Monday December 14th 2026 5:21 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com>)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Tests;

use Corevitals\Auditron\Check\CsrfConfigurationCheck;
use Corevitals\Auditron\Check\InsecureFirewallCheck;
use Corevitals\Auditron\Check\SessionCookieFlagsCheck;
use Corevitals\Auditron\Check\WeakPasswordHashersCheck;
use Corevitals\Auditron\Command\RunChecksCommand;
use Corevitals\Auditron\Config\SymfonyConfigResolver;
use Corevitals\Auditron\Domain\CheckStatus;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Tester\CommandTester;

final class SymfonyConfigResolverTest extends TestCase
{
    private string $root;
    private string $cwd;

    protected function setUp(): void
    {
        $this->cwd = getcwd();
        $this->root = sys_get_temp_dir() . '/auditron-' . bin2hex(random_bytes(8));
        mkdir($this->root . '/config/packages/prod', 0700, true);
        chdir($this->root);
    }

    protected function tearDown(): void
    {
        chdir($this->cwd);
        $files = new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS);
        foreach (new \RecursiveIteratorIterator($files, \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->root);
    }

    public function testConfigurationLayersAndOrderedRules(): void
    {
        file_put_contents('config/defaults.yaml', <<<YAML
framework:
    session: { cookie_secure: false, cookie_httponly: true }
security:
    access_control: [{ path: ^/first }]
YAML);
        file_put_contents('config/packages/custom.yaml', <<<YAML
imports:
    - { resource: ../defaults.yaml }
framework:
    session: { cookie_secure: true }
when@prod:
    framework:
        session: { cookie_samesite: lax }
    security:
        access_control: [{ path: ^/second }]
when@test:
    framework:
        session: { cookie_samesite: strict }
YAML);
        file_put_contents('config/packages/prod/override.yaml', 'framework: { session: { cookie_secure: false } }');
        $prod = new SymfonyConfigResolver($this->root);
        self::assertSame(['cookie_secure' => false, 'cookie_httponly' => true, 'cookie_samesite' => 'lax'], $prod->resolve('framework')['session']);
        self::assertSame(['^/first', '^/second'], array_column($prod->resolve('security')['access_control'], 'path'));
        self::assertSame(CheckStatus::FAILED, (new SessionCookieFlagsCheck())->runWithConfig($prod)->status);
        $test = new SymfonyConfigResolver($this->root, 'test');
        self::assertSame('strict', $test->resolve('framework')['session']['cookie_samesite']);
        self::assertSame(CheckStatus::PASSED, (new SessionCookieFlagsCheck())->runWithConfig($test)->status);
    }

    public function testCommandSelectsEnvironmentForAllChecks(): void
    {
        file_put_contents('config/packages/app.yaml', <<<YAML
when@prod:
    framework:
        csrf_protection: false
        session: { cookie_secure: false, cookie_samesite: lax }
    security:
        password_hashers: { User: md5 }
        firewalls:
            main:
                form_login: { enable_csrf: false }
YAML);
        $tester = new CommandTester(new RunChecksCommand([
            new CsrfConfigurationCheck(), new SessionCookieFlagsCheck(),
            new InsecureFirewallCheck(), new WeakPasswordHashersCheck(),
        ]));
        self::assertSame(1, $tester->execute([]));
        self::assertStringContainsString('4 critical issues', $tester->getDisplay());
        self::assertSame(0, $tester->execute(['--env' => 'test']));
        self::assertSame(2, $tester->execute(['--env' => '../prod']));
    }

    public function testUnsupportedCodeIsNeverExecuted(): void
    {
        self::assertSame(CheckStatus::SKIPPED, (new CsrfConfigurationCheck())->run()->status);
        file_put_contents('config/packages/prod/app.php', '<?php throw new Exception();');
        $result = (new CsrfConfigurationCheck())->run();
        self::assertSame(CheckStatus::WARNING, $result->status);
        self::assertStringContainsString('prod/app.php', $result->messages[0]);
    }

    public function testDynamicSettingsDoNotMaskKnownFailures(): void
    {
        file_put_contents('config/packages/app.yaml', <<<YAML
framework: { csrf_protection: '%env(bool:CSRF)%' }
security: { password_hashers: { User: md5, Admin: '%algo%' } }
YAML);
        self::assertSame(CheckStatus::WARNING, (new CsrfConfigurationCheck())->run()->status);
        self::assertSame(CheckStatus::FAILED, (new WeakPasswordHashersCheck())->run()->status);
    }

    public function testUnknownCookiePolicyIsDistinctFromExplicitNull(): void
    {
        $file = 'config/packages/session.yaml';
        file_put_contents($file, "framework: { session: { cookie_samesite: '%env(POLICY)%' } }");
        self::assertSame(CheckStatus::WARNING, (new SessionCookieFlagsCheck())->run()->status);
        file_put_contents($file, 'framework: { session: { cookie_samesite: null } }');
        self::assertSame(CheckStatus::FAILED, (new SessionCookieFlagsCheck())->run()->status);
    }

    public function testBrokenImportsAndYamlFailWithoutDisclosingContents(): void
    {
        foreach (['imports: [{ resource: app.yaml }]', 'imports: [{ resource: missing.yaml }]', 'framework: [secret'] as $yaml) {
            file_put_contents('config/packages/app.yaml', $yaml);
            $result = (new CsrfConfigurationCheck())->run();
            self::assertSame(CheckStatus::FAILED, $result->status);
            self::assertStringNotContainsString('secret', $result->messages[0]);
        }
    }
}
