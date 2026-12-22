<?php

declare(strict_types=1);

namespace Brama;

final class ChallengePass
{
    public function __construct(
        public readonly string $type,
        public readonly ?string $activation,
        public readonly ?ChallengeCookie $renewal,
    ) {
    }
}
