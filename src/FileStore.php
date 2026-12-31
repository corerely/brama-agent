<?php

declare(strict_types=1);

namespace Brama;

final class FileStore implements CounterStore
{
    public function __construct(
        private readonly string $dir,
        private readonly bool $wait = true,
        private readonly bool $createOnRead = true,
    ) {
    }

    public function hit(string $key, int $window, int $limit, int $now, bool $keepLatest = false, ?int $since = null): int
    {
        return $this->update($key, static function (mixed $timestamps) use ($window, $limit, $now, $keepLatest, $since): array {
            [$updated, $kept] = ApcuStore::slide(\is_array($timestamps) ? $timestamps : [], $window, $limit, $now, $keepLatest, $since);

            return [\count($kept), $updated ? $kept : null, time() + max(1, $window)];
        });
    }

    public function get(string $key): ?string
    {
        $value = $this->update($key, static fn (mixed $value): array => [$value, null, null], LOCK_SH);

        return \is_string($value) ? $value : null;
    }

    public function set(string $key, string $value, int $ttl): void
    {
        $this->update($key, static fn (): array => [null, $value, self::expiry($ttl)]);
    }

    public function increment(string $key, int $ttl): int
    {
        return $this->update($key, static function (mixed $count, ?int $expires) use ($ttl): array {
            $count = \is_int($count) ? $count + 1 : 1;

            return [$count, $count, $count === 1 ? self::expiry($ttl) : $expires];
        });
    }

    public function delete(string $key): bool
    {
        $hash = sha1($key);
        $path = $this->dir . '/' . substr($hash, 0, 2) . '/' . $hash;
        $file = $this->open($path, LOCK_SH, $key);
        if ($file === null) {
            return false;
        }

        try {
            $entry = @unserialize((string) stream_get_contents($file), ['allowed_classes' => false]);
            if (!@unlink($path) && is_file($path)) {
                throw new StoreException("Cannot delete the store file for {$key}");
            }

            return self::live($entry, time());
        } finally {
            flock($file, LOCK_UN);
            fclose($file);
        }
    }

    public function name(): string
    {
        return 'file';
    }

    /** @param callable(mixed, ?int): array{mixed, mixed, ?int} $change */
    private function update(string $key, callable $change, int $lock = LOCK_EX): mixed
    {
        $hash = sha1($key);
        $dir = $this->dir . '/' . substr($hash, 0, 2);
        if (($lock === LOCK_EX || $this->createOnRead) && !is_dir($dir) && !@mkdir($dir, 0775, true) && !is_dir($dir)) {
            throw new StoreException("Cannot create {$dir}");
        }
        $file = $this->open("{$dir}/{$hash}", $lock, $key);
        if ($file === null) {
            return $change(null, null)[0];
        }

        try {
            $entry = @unserialize((string) stream_get_contents($file), ['allowed_classes' => false]);
            $live = self::live($entry, time());
            [$result, $value, $expires] = $change($live ? $entry['v'] : null, $live ? $entry['e'] : null);
            if ($value !== null) {
                ftruncate($file, 0);
                rewind($file);
                if (@fwrite($file, serialize(['e' => $expires ?? 0, 'v' => $value])) === false) {
                    throw new StoreException("Cannot write the store file for {$key}");
                }
                fflush($file);
            }

            return $result;
        } finally {
            flock($file, LOCK_UN);
            fclose($file);
        }
    }

    /** Optionally sweep just the buckets with this first hash digit. */
    public function sweep(int $now, ?string $digit = null): int
    {
        $deleted = 0;
        $prefix = $digit ?? '[0-9a-f]';
        foreach (glob($this->dir . "/{$prefix}[0-9a-f]/*", GLOB_NOSORT) ?: [] as $path) {
            $file = @fopen($path, 'r');
            if ($file === false) {
                continue;
            }
            if (flock($file, LOCK_EX | LOCK_NB)) {
                $entry = @unserialize((string) stream_get_contents($file), ['allowed_classes' => false]);
                if (!self::live($entry, $now) && @unlink($path)) {
                    $deleted++;
                }
                flock($file, LOCK_UN);
            }
            fclose($file);
        }

        return $deleted;
    }

    /** @return resource|null */
    private function open(string $path, int $lock, string $key)
    {
        for ($attempt = 0; $attempt < 3; $attempt++) {
            $file = @fopen($path, $lock === LOCK_SH ? 'r' : 'c+');
            if ($file === false) {
                if ($lock === LOCK_SH) {
                    return null;
                }
                throw new StoreException("Cannot open the store file for {$key}");
            }
            if (!flock($file, $lock | ($this->wait ? 0 : LOCK_NB))) {
                fclose($file);
                throw new StoreException("The store file for {$key} is locked");
            }
            clearstatcache(true, $path);
            $linked = @stat($path);
            if ($linked !== false && $linked['ino'] === fstat($file)['ino']) {
                return $file;
            }
            flock($file, LOCK_UN);
            fclose($file);
        }

        throw new StoreException("The store file for {$key} kept being deleted");
    }

    private static function live(mixed $entry, int $now): bool
    {
        return \is_array($entry) && \array_key_exists('v', $entry) && \is_int($entry['e'] ?? null)
            && ($entry['e'] === 0 || $entry['e'] > $now);
    }

    private static function expiry(int $ttl): int
    {
        return $ttl > 0 ? time() + $ttl : 0;
    }
}
