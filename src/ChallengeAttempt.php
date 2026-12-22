<?php

declare(strict_types=1);

namespace Brama;

final class ChallengeAttempt
{
    public const FIELD = '__brama_challenge';
    public const RETRY = '__brama_retry';
    public const COOKIE = '__Host-brama_probe';

    public function __construct(
        public readonly string $type,
        public readonly string $probeHash,
        public readonly bool $canSolve,
        public readonly ?string $captchaHash = null,
        public readonly ?string $reportId = null,
        public readonly bool $expired = false,
        public readonly ?string $activation = null,
        public readonly ?string $rule = null,
    ) {
    }
}
