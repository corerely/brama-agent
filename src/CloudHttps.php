<?php

declare(strict_types=1);

namespace Brama;

/**
 * The curl options every request from the engine's CLI to Brama Cloud shares: HTTPS only, with
 * the certificate checked and no redirects, and the site key as a bearer token.
 */
final class CloudHttps
{
    /**
     * @param list<string> $headers further request headers
     * @param string|null $caFile a CA file to trust instead of the system's, for the tests' stub
     * @return array<int, mixed>
     */
    public static function options(LocalSettings $local, array $headers, ?string $caFile): array
    {
        return [
            CURLOPT_HTTPHEADER => ["Authorization: Bearer {$local->siteKey}", ...$headers],
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ] + ($caFile === null ? [] : [CURLOPT_CAINFO => $caFile]);
    }
}
