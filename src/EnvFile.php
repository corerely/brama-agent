<?php

declare(strict_types=1);

namespace Brama;

/**
 * BunkerWeb's variables.env format, used by local.env: one KEY=value line per
 * setting, blank lines and lines starting with "#" ignored, the value trimmed and used as
 * written, with no quotes. A later line for the same key wins. Multi-line values are not
 * supported. Unlike BunkerWeb, which drops what it cannot read, any bad line is an error.
 */
final class EnvFile
{
    private const KEY = '/^[A-Za-z0-9_.-]+$/D';

    /**
     * @param list<string> $keys
     * @return array<string, string>
     * @throws \InvalidArgumentException
     */
    public static function parse(string $text, array $keys): array
    {
        $known = array_fill_keys($keys, true);
        $settings = [];
        foreach (preg_split('/\r\n|\n|\r/', $text) as $number => $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }

            $equals = strpos($line, '=');
            $key = $equals === false ? '' : trim(substr($line, 0, $equals));
            if (preg_match(self::KEY, $key) !== 1) {
                throw new \InvalidArgumentException('Line ' . ($number + 1) . ' is not KEY=value');
            }
            if (!isset($known[$key])) {
                throw new \InvalidArgumentException("Unknown setting {$key}");
            }

            $settings[$key] = trim(substr($line, $equals + 1));
        }

        return $settings;
    }

    /**
     * @param list<string> $keys
     * @return array<string, string>
     * @throws \RuntimeException
     */
    public static function loadPrivate(string $file, array $keys, int $maxBytes = 8192): array
    {
        clearstatcache(true, $file);
        $mode = @fileperms($file);
        if ($mode === false) {
            throw new \RuntimeException("{$file} is missing");
        }
        if (($mode & 0o044) !== 0) {
            throw new \RuntimeException(sprintf('%s holds a secret and must not be readable by its group or others (mode %o); run chmod 600', $file, $mode & 0o777));
        }
        $text = @file_get_contents($file, false, null, 0, $maxBytes + 1);
        if ($text === false) {
            throw new \RuntimeException("{$file} cannot be read");
        }
        if (\strlen($text) > $maxBytes) {
            throw new \RuntimeException("{$file} is larger than {$maxBytes} bytes");
        }

        try {
            return self::parse($text, $keys);
        } catch (\InvalidArgumentException $e) {
            throw new \RuntimeException("{$file}: {$e->getMessage()}");
        }
    }

    /**
     * Split a list setting on whitespace. A user agent or URI pattern
     * therefore cannot contain a space; write \s or \x20 instead.
     *
     * @return list<string>
     */
    public static function split(string $value): array
    {
        return preg_split('/\s+/', $value, -1, PREG_SPLIT_NO_EMPTY);
    }
}
