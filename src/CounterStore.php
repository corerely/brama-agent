<?php

declare(strict_types=1);

namespace Brama;

interface CounterStore
{
    public const FOREVER = 0;

    public function hit(string $key, int $window, int $limit, int $now): int;

    public function get(string $key): ?string;

    public function set(string $key, string $value, int $ttl): void;

    public function increment(string $key, int $ttl): int;

    public function delete(string $key): bool;

    public function name(): string;
}
