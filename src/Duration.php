<?php

declare(strict_types=1);

namespace Brama;

/** A duration setting such as "50", "50ms", "1s" or "1d". "m" is minutes and "M" months. */
final class Duration
{
    private const UNITS = [
        'ms' => 1,
        's' => 1000,
        'm' => 60000,
        'h' => 3600000,
        'd' => 86400000,
        'w' => 604800000,
        'M' => 2592000000,
        'y' => 31536000000,
    ];

    /**
     * @param string $defaultUnit the unit of a bare number, and of the result
     * @return int|null null for an empty or invalid value. A duration above zero that is shorter
     *     than one $defaultUnit is 1, because callers read 0 as "disabled" or "forever".
     */
    public static function parse(?string $value, string $defaultUnit): ?int
    {
        if ($value === null || $value === '' || preg_match('/^(\d+)([A-Za-z]*)$/D', $value, $match) !== 1) {
            return null;
        }

        $defaultFactor = self::UNITS[$defaultUnit] ?? null;
        $factor = self::UNITS[$match[2] === '' ? $defaultUnit : $match[2]] ?? null;
        if ($defaultFactor === null || $factor === null) {
            return null;
        }

        $amount = (float) $match[1];
        $result = floor($amount * $factor / $defaultFactor);
        if ($result >= PHP_INT_MAX) {
            return null;
        }

        return $result === 0.0 && $amount > 0 ? 1 : (int) $result;
    }
}
