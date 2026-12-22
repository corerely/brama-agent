<?php

declare(strict_types=1);

namespace Brama;

interface CounterStore
{
    public const FOREVER = 0;

    /** Prune and count a sliding window without recording a hit. */
    public const READ_WINDOW = -1;

    /**
     * Keep the newest limit + 1 hits when requested. The default caps at the first excess hit.
     * Discard hits before $since when a synced unban resets the window.
     */
    public function hit(string $key, int $window, int $limit, int $now, bool $keepLatest = false, ?int $since = null): int;

    public function get(string $key): ?string;

    public function set(string $key, string $value, int $ttl): void;

    public function increment(string $key, int $ttl): int;

    public function delete(string $key): bool;

    public function name(): string;
}
