<?php

declare(strict_types=1);

namespace Brama;

final class RedisStore implements CounterStore
{
    private const HIT = <<<'LUA'
        local raw = redis.call("GET", KEYS[1])
        local timestamps = {}
        if raw then
            timestamps = cjson.decode(raw)
        end
        local now = tonumber(ARGV[1])
        local window = tonumber(ARGV[2])
        local limit = tonumber(ARGV[3])
        local keep_latest = ARGV[4] == "1"
        local since = tonumber(ARGV[5])
        local updated = false
        local kept = {}
        for _, timestamp in ipairs(timestamps) do
            if now - timestamp <= window and (not since or timestamp >= since) then
                table.insert(kept, timestamp)
            else
                updated = true
            end
        end
        if keep_latest or #kept <= limit then
            table.insert(kept, now)
            updated = true
            if keep_latest and #kept - 1 > limit then
                local oldest = 1
                for index = 2, #kept do
                    if kept[index] < kept[oldest] then
                        oldest = index
                    end
                end
                table.remove(kept, oldest)
            end
        end
        if updated then
            redis.call("SET", KEYS[1], cjson.encode(kept), "EX", window)
        end
        return #kept
        LUA;

    private const INCREMENT = <<<'LUA'
        local count = redis.call("INCR", KEYS[1])
        local ttl = tonumber(ARGV[1])
        if count == 1 and ttl > 0 then
            redis.call("EXPIRE", KEYS[1], ttl)
        end
        return count
        LUA;

    public const DOWN_SECONDS = 10;

    private ?bool $failed = null;

    public function __construct(
        private readonly RedisClient $client,
        private readonly string $prefix,
        private readonly ?string $downMarker = null,
    ) {
    }

    /** The store the rules name, with the Redis-down marker the request path and the CLI share. */
    public static function fromRules(Rules $rules, Paths $paths): ?self
    {
        return self::fromSection($rules->section('redis'), $paths->redisDown());
    }

    /**
     * From the rules file's redis section, which sync compiles from local settings. No section
     * is no Redis.
     *
     * @param array<string, mixed>|null $section
     */
    public static function fromSection(?array $section, ?string $downMarker): ?self
    {
        if ($section === null) {
            return null;
        }

        return new self(
            new RedisClient(
                $section['host'],
                $section['port'],
                $section['timeout_ms'] / 1000,
                $section['database'],
                $section['password'],
                $section['username'],
                persistent: PHP_SAPI === 'fpm-fcgi',
            ),
            $section['prefix'],
            $downMarker,
        );
    }

    public function hit(string $key, int $window, int $limit, int $now, bool $keepLatest = false, ?int $since = null): int
    {
        return (int) $this->call('EVAL', self::HIT, 1, $this->prefix . $key, $now, max(1, $window), $limit, (int) $keepLatest, $since ?? '');
    }

    public function get(string $key): ?string
    {
        $value = $this->call('GET', $this->prefix . $key);

        return \is_string($value) ? $value : null;
    }

    public function set(string $key, string $value, int $ttl): void
    {
        $ttl > 0
            ? $this->call('SET', $this->prefix . $key, $value, 'EX', $ttl)
            : $this->call('SET', $this->prefix . $key, $value);
    }

    public function increment(string $key, int $ttl): int
    {
        return (int) $this->call('EVAL', self::INCREMENT, 1, $this->prefix . $key, $ttl);
    }

    public function delete(string $key): bool
    {
        return (int) $this->call('DEL', $this->prefix . $key) > 0;
    }

    public function name(): string
    {
        return 'redis';
    }

    private function call(string|int ...$args): mixed
    {
        if ($this->failed === null && $this->markedDown()) {
            $this->failed = true;
            throw new StoreException('Redis failed within the last ' . self::DOWN_SECONDS . ' seconds; not tried');
        }
        if ($this->failed) {
            throw new StoreException('Redis already failed during this request');
        }
        $this->failed = false;

        try {
            return $this->client->call(...$args);
        } catch (StoreException $e) {
            $this->failed = true;
            if ($this->downMarker !== null && $e->getCode() !== StoreException::REPLIED) {
                @touch($this->downMarker);
            }
            throw $e;
        }
    }

    private function markedDown(): bool
    {
        if ($this->downMarker === null) {
            return false;
        }
        $failedAt = @filemtime($this->downMarker);

        return $failedAt !== false && time() - $failedAt < self::DOWN_SECONDS;
    }
}
