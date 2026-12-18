<?php

declare(strict_types=1);

namespace Brama;

final class StoreErrorCounter implements ErrorCounter
{
    /** @var array<string, true> */
    private array $counted = [];

    public function __construct(private readonly CounterStore $store)
    {
    }

    public function increment(string $name): void
    {
        if (isset($this->counted[$name])) {
            return;
        }
        $this->counted[$name] = true;

        try {
            $this->store->increment("error:{$name}", CounterStore::FOREVER);
        } catch (\Throwable) {
        }
    }
}
