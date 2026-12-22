<?php

declare(strict_types=1);

namespace Brama;

final class ChallengeCookie
{
    public const NAME = '__Host-brama_pass';

    // PHP rejects cookie dates past 9999-12-31 23:59:59 UTC.
    private const LAST_COOKIE_SECOND = 253402300799;

    public function __construct(
        public readonly string $value,
        public readonly int $expiresAt,
    ) {
    }

    public function send(string $name = self::NAME): bool
    {
        return !headers_sent() && setcookie($name, $this->value, $this->attributes());
    }

    /** @return array{expires:int, path:string, secure:bool, httponly:bool, samesite:string} */
    public function attributes(): array
    {
        return [
            'expires' => min($this->expiresAt, self::LAST_COOKIE_SECOND),
            'path' => '/',
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Lax',
        ];
    }
}
