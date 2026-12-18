<?php

declare(strict_types=1);

namespace Brama;

final class Decision
{
    /** @param array<string, string> $data */
    private function __construct(
        public readonly bool $blocks,
        public readonly string $reason,
        public readonly string $counter,
        public readonly array $data,
        public readonly int $status,
    ) {
    }

    /** @param array<string, string> $data */
    public static function allow(string $reason, string $counter, array $data): self
    {
        return new self(false, $reason, $counter, $data, 200);
    }

    /** @param array<string, string> $data */
    public static function block(string $reason, string $counter, array $data, int $status = 403): self
    {
        return new self(true, $reason, $counter, $data, $status);
    }
}
