<?php

declare(strict_types=1);

namespace Brama;

final class ApcuStore implements CounterStore
{
    private const PREFIX = 'brama:';
    private const PRESENT = self::PREFIX . 'present';

    public static function isUsable(): bool
    {
        return \function_exists('apcu_enabled') && apcu_enabled();
    }

    /**
     * Counts apcu_emptied when APCu has lost everything since the last request: php-fpm restarted,
     * or APCu ran out of memory and wiped itself, which with apc.ttl=0 it does whole (A1.11). The
     * bans it held are gone either way. One fetch per request; the first request after the wipe
     * puts the key back, so each wipe is counted once.
     */
    public static function countIfEmptied(ErrorCounter $errors): void
    {
        if (apcu_fetch(self::PRESENT) === false && apcu_add(self::PRESENT, 1)) {
            $errors->increment('apcu_emptied');
        }
    }

    public function hit(string $key, int $window, int $limit, int $now, bool $keepLatest = false, ?int $since = null): int
    {
        $timestamps = apcu_fetch(self::PREFIX . $key);
        [$updated, $kept] = self::slide(\is_array($timestamps) ? $timestamps : [], $window, $limit, $now, $keepLatest, $since);

        if ($updated && !apcu_store(self::PREFIX . $key, $kept, max(1, $window))) {
            throw new StoreException('Cannot write to APCu');
        }

        return \count($kept);
    }

    public function get(string $key): ?string
    {
        $value = apcu_fetch(self::PREFIX . $key);

        return \is_string($value) ? $value : null;
    }

    public function set(string $key, string $value, int $ttl): void
    {
        if (!apcu_store(self::PREFIX . $key, $value, max(0, $ttl))) {
            throw new StoreException('Cannot write to APCu');
        }
    }

    public function increment(string $key, int $ttl): int
    {
        apcu_add(self::PREFIX . $key, 0, max(0, $ttl));
        $count = apcu_inc(self::PREFIX . $key, 1, $success);
        if (!$success || !\is_int($count)) {
            throw new StoreException('Cannot increment in APCu');
        }

        return $count;
    }

    public function delete(string $key): bool
    {
        return apcu_delete(self::PREFIX . $key) === true;
    }

    public function name(): string
    {
        return 'apcu';
    }

    /**
     * limit_req_timestamps.
     *
     * @param array<mixed> $timestamps
     * @return array{bool, list<int>} whether anything changed, and the timestamps to keep
     */
    public static function slide(array $timestamps, int $window, int $limit, int $now, bool $keepLatest = false, ?int $since = null): array
    {
        $kept = [];
        $updated = false;
        foreach ($timestamps as $timestamp) {
            if (\is_int($timestamp) && $now - $timestamp <= $window && ($since === null || $timestamp >= $since)) {
                $kept[] = $timestamp;
            } else {
                $updated = true;
            }
        }

        if ($keepLatest || \count($kept) <= $limit) {
            $kept[] = $now;
            $updated = true;
            if ($keepLatest && \count($kept) - 1 > $limit) {
                unset($kept[array_search(min($kept), $kept, true)]);
                $kept = array_values($kept);
            }
        }

        return [$updated, $kept];
    }
}
