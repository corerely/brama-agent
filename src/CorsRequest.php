<?php

declare(strict_types=1);

namespace Brama;

final class CorsRequest
{
    private function __construct(
        private readonly array $policy,
        private readonly ?string $responseOrigin,
        private readonly bool $options,
        public readonly bool $preflight,
        public readonly bool $deniesOrigin,
    ) {
    }

    /** @param array<string, mixed> $server */
    public static function evaluate(array $rules, Request $request, array $server, bool $blocked): ?self
    {
        $policy = Cors::policy($rules, $request->uri);
        if ($policy === null) {
            return null;
        }

        $origin = $server['HTTP_ORIGIN'] ?? null;
        $origin = is_string($origin) && $origin !== '' ? $origin : null;
        $options = $request->method === 'OPTIONS';
        $attempt = $options && $origin !== null && isset($server['HTTP_ACCESS_CONTROL_REQUEST_METHOD']);
        $preflight = !$blocked && $attempt && Cors::allowsPreflight(
            $policy,
            $origin,
            $server['HTTP_ACCESS_CONTROL_REQUEST_METHOD'],
            $server['HTTP_ACCESS_CONTROL_REQUEST_HEADERS'] ?? '',
        );

        return new self(
            $policy,
            $attempt && !$preflight ? null : $origin,
            $options,
            $preflight,
            ($policy['deny'] ?? false) && $origin !== null && Cors::permission($policy, $origin) === null,
        );
    }

    public function apply(SecurityMode $mode): bool
    {
        return Cors::apply($this->policy, $this->responseOrigin, $this->options, $this->preflight, $mode);
    }
}
