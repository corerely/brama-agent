<?php

declare(strict_types=1);

namespace Brama;

final class GeoDatabase
{
    public const KINDS = ['country' => 1, 'asn' => 2];
    public const HEADER_BYTES = 16;
    public const MAX_BYTES = 32 * 1024 * 1024;

    /** @return array{sha256: string, size: int, month: string}|null */
    public static function manifest(mixed $entry): ?array
    {
        if (!\is_array($entry)
            || !\is_string($entry['sha256'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $entry['sha256']) !== 1
            || !\is_int($entry['size'] ?? null) || $entry['size'] < self::HEADER_BYTES || $entry['size'] > self::MAX_BYTES
            || !\is_string($entry['month'] ?? null) || preg_match('/^[0-9]{4}-(0[1-9]|1[0-2])$/D', $entry['month']) !== 1) {
            return null;
        }

        return ['sha256' => $entry['sha256'], 'size' => $entry['size'], 'month' => $entry['month']];
    }

    /** @return array{type: int, ipv4: int, ipv6: int}|null */
    public static function header(string $header, string $kind, int $size): ?array
    {
        if (\strlen($header) !== self::HEADER_BYTES || !str_starts_with($header, 'BRG1')) {
            return null;
        }
        $counts = unpack('Ntype/Nipv4/Nipv6', $header, 4);
        if ($counts['type'] !== self::KINDS[$kind] || $counts['ipv4'] < 0 || $counts['ipv6'] < 0
            || self::HEADER_BYTES + 8 * $counts['ipv4'] + 12 * $counts['ipv6'] !== $size) {
            return null;
        }

        return $counts;
    }
}
