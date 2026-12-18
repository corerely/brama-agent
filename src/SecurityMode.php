<?php

declare(strict_types=1);

namespace Brama;

enum SecurityMode: string
{
    case Block = 'block';
    case Detect = 'detect';

    public static function fromRules(mixed $value): ?self
    {
        return $value === null ? self::Block : (\is_string($value) ? self::tryFrom($value) : null);
    }
}
