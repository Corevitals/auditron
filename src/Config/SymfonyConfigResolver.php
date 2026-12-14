<?php

/**
 * Auditron - Symfony Security Configuration Auditing Tool
 * Author: Timothy Lorens (tlorens@corevitals.com)
 * File: SymfonyConfigResolver.php
 * Created: Monday, December 14th 2026
 * -----
 * Last Modified: Monday December 14th 2026 5:20 pm
 * Modified By: Timothy Lorens (tlorens@corevitals.com>)
 * -----
 * Copyright 2020 - 2026, CoreVitals, LLC
 */

declare(strict_types=1);

namespace Corevitals\Auditron\Config;

use InvalidArgumentException;
use RuntimeException;
use Symfony\Component\Yaml\Exception\ParseException;
use Symfony\Component\Yaml\Yaml;

final class SymfonyConfigResolver
{
    private readonly string $root;
    private array $sections = [];
    private array $warnings = [];
    private array $active   = [];
    private bool $loaded    = false;

    public function __construct(string $projectDir, public readonly string $environment = 'prod')
    {
        if (! preg_match('/^[a-zA-Z0-9_-]+$/D', $environment)) {
            throw new InvalidArgumentException('Environment must contain only letters, numbers, underscores or hyphens.');
        }

        $this->root = realpath($projectDir) ?: throw new InvalidArgumentException('Invalid project directory.');
    }

    public function resolve(string $section): ?array
    {
        if (!$this->loaded) {
            $this->sections = [];

            $config = $this->root . '/config';
            foreach (["$config/packages", "$config/packages/$this->environment"] as $directory) {
                foreach (glob($directory . '/*.{php,xml,yaml,yml}', GLOB_BRACE) ?: [] as $file) {
                    $this->load($file);
                }
            }

            $format = is_file("$config/services.yaml") ? 'yaml' : 'php';
            foreach (["$config/services.$format", "$config/services_$this->environment.$format"] as $file) {
                if (is_file($file)) {
                    $this->load($file);
                }
            }
            $this->loaded = true;
        }

        return $this->sections[$section] ?? null;
    }

    /** @return list<string> */
    public function warnings(): array
    {
        return array_keys($this->warnings);
    }

    private function load(string $file): void
    {
        $path = realpath($file);
        if (! $path || !str_starts_with($path, $this->root . '/')) {
            $this->warnings['Skipped configuration outside the project or with an unresolved path.'] = true;
            return;
        }

        $name = substr($path, strlen($this->root) + 1);
        if (isset($this->active[$path])) {
            throw new RuntimeException("Circular configuration import at $name.");
        }

        if (! in_array(pathinfo($path, PATHINFO_EXTENSION), ['yaml', 'yml'], true)) {
            $this->warnings["Cannot statically resolve $name."] = true;
            return;
        }

        $this->active[$path] = true;
        try {
            $data = Yaml::parseFile($path, Yaml::PARSE_CUSTOM_TAGS) ?? [];

            if (!is_array($data) || ($data && array_is_list($data))) {
                throw new RuntimeException("Expected a configuration mapping in $name.");
            }

            $this->apply($data, $path);
            $key = 'when@' . $this->environment;

            if (array_key_exists($key, $data)) {
                if (!is_array($data[$key])) {
                    throw new RuntimeException("Invalid $key block in $name.");
                }
                $this->apply($data[$key], $path);
            }
        } catch (ParseException $e) {
            throw new RuntimeException("Cannot parse $name at line {$e->getParsedLine()}.");
        } finally {
            unset($this->active[$path]);
        }
    }

    private function apply(array $data, string $path): void
    {
        $name = substr($path, strlen($this->root) + 1);

        $imports = $data['imports'] ?? [];
        if (!is_array($imports)) {
            throw new RuntimeException("Invalid imports in $name.");
        }

        foreach ($imports as $import) {
            $resource = is_string($import) ? $import : ($import['resource'] ?? null);
            if (!is_string($resource) || $resource === '') {
                throw new RuntimeException("Invalid import in $name.");
            }

            $resource = str_replace(['%kernel.project_dir%', '%kernel.environment%'], [$this->root, $this->environment], $resource);
            if (str_contains($resource, '%') || str_starts_with($resource, '@') || str_contains($resource, '://')) {
                $this->warnings["Unresolved configuration import in $name."] = true;
                continue;
            }

            $pattern = str_starts_with($resource, '/') ? $resource : dirname($path) . '/' . $resource;
            $files   = glob($pattern, GLOB_BRACE) ?: [];
            if (!$files && empty($import['ignore_errors'])) {
                throw new RuntimeException("Missing configuration import in $name.");
            }

            foreach ($files as $file) {
                $this->load($file);
            }
        }

        foreach ($data as $key => $value) {
            if (! is_string($key) || str_starts_with($key, 'when@') || in_array($key, ['imports', 'services', 'parameters'], true)) {
                continue;
            }

            if (! is_array($value)) {
                if ($value !== null && in_array($key, ['security', 'framework'], true)) {
                    throw new RuntimeException("Expected a mapping for $key in $name.");
                }
                continue;
            }
            $this->sections[$key] = $this->merge($this->sections[$key] ?? [], $value);
        }
    }

    // Preserve ordered rules such as access_control across configuration layers.
    private function merge(array $base, array $override): array
    {
        foreach ($override as $key => $value) {
            if (is_int($key)) {
                $base[] = $value;
            } elseif (is_array($value) && is_array($base[$key] ?? null)) {
                $base[$key] = $this->merge($base[$key], $value);
            } else {
                $base[$key] = $value;
            }
        }

        return $base;
    }
}
