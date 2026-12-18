<?php

declare(strict_types=1);

namespace Brama;

/**
 * The compiled rules: one PHP file returning an array, written by `brama sync`.
 *
 * Each version has its own file, rules/rules-<version>.php, and rules/current holds the
 * active file's name. A new name is always compiled fresh by opcache, so a new version
 * takes effect on the next request even with opcache.validate_timestamps=0, and a request
 * never sees a half-written file.
 */
final class Rules
{
    public const SCHEMA = 2;

    private const FILE_NAME = '/^rules-([A-Za-z0-9_-]{1,64})\.php$/D';
    private const MAX_POINTER_BYTES = 128;

    /** @param array<string, mixed> $data */
    private function __construct(
        public readonly string $version,
        public readonly SecurityMode $mode,
        public readonly array $data,
    ) {
    }

    /**
     * A section by name, or null when the rules leave it out, as they do for a check that is off.
     *
     * @return array<mixed>|null
     */
    public function section(string $name): ?array
    {
        return \is_array($this->data[$name] ?? null) ? $this->data[$name] : null;
    }

    public static function fileName(string $version): string
    {
        return "rules-{$version}.php";
    }

    public static function load(Paths $paths): self|RulesError
    {
        $pointer = $paths->currentRules();
        if (!is_file($pointer)) {
            return RulesError::Missing;
        }

        $name = @file_get_contents($pointer, false, null, 0, self::MAX_POINTER_BYTES);
        if ($name === false) {
            return RulesError::Unreadable;
        }
        if (preg_match(self::FILE_NAME, rtrim($name, "\r\n"), $match) !== 1) {
            return RulesError::Invalid;
        }

        return self::loadVersion($paths, $match[1]);
    }

    public static function loadVersion(Paths $paths, string $version): self|RulesError
    {
        if (preg_match(self::FILE_NAME, self::fileName($version)) !== 1) {
            return RulesError::Invalid;
        }
        $file = $paths->rulesDir() . '/' . self::fileName($version);
        if (!is_file($file)) {
            return RulesError::Missing;
        }
        if (!is_readable($file)) {
            return RulesError::Unreadable;
        }

        try {
            $data = (static fn (string $file): mixed => include $file)($file);
        } catch (\Throwable) {
            return RulesError::Invalid;
        }

        return self::fromArray($data, $version);
    }

    private static function fromArray(mixed $data, string $version): self|RulesError
    {
        if (!\is_array($data)) {
            return RulesError::Invalid;
        }
        if (($data['schema'] ?? null) !== self::SCHEMA) {
            return RulesError::WrongSchema;
        }
        if (($data['version'] ?? null) !== $version) {
            return RulesError::Invalid;
        }
        $mode = SecurityMode::fromRules($data['security_mode'] ?? null);
        if ($mode === null) {
            return RulesError::Invalid;
        }

        return new self($version, $mode, $data);
    }
}
