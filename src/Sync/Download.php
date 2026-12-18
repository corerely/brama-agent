<?php

declare(strict_types=1);

namespace Brama\Sync;

use Brama\CloudHttps;
use Brama\LocalSettings;

/** GET /v1/bundle from Brama Cloud with the site key, through the curl extension. */
final class Download
{
    public const MAX_BYTES = 32 * 1024 * 1024;
    private const CONNECT_SECONDS = 10;
    private const TOTAL_SECONDS = 60;

    /** @param string|null $caFile a CA file to trust instead of the system's, for the tests' stub */
    public function __construct(private readonly ?string $caFile = null)
    {
    }

    /**
     * @return array{int, string, ?string} the status, the body (decompressed) and the ETag
     * @throws SyncFailed
     */
    public function bundle(LocalSettings $local, ?string $etag): array
    {
        $body = '';
        $tooLarge = false;
        $received = null;
        $curl = curl_init($local->cloudUrl . '/v1/bundle');
        curl_setopt_array($curl, [
            CURLOPT_HTTPGET => true,
            CURLOPT_ENCODING => 'gzip',
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_SECONDS,
            CURLOPT_TIMEOUT => self::TOTAL_SECONDS,
            // The limit is on the decompressed bytes, so a small gzip body cannot fill memory.
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$body, &$tooLarge): int {
                if (\strlen($body) + \strlen($chunk) > self::MAX_BYTES) {
                    $tooLarge = true;

                    return 0;
                }
                $body .= $chunk;

                return \strlen($chunk);
            },
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$received): int {
                if (preg_match('/^ETag:\s*(.*?)\s*$/iD', $line, $match) === 1 && $match[1] !== '') {
                    $received = $match[1];
                }

                return \strlen($line);
            },
        ] + CloudHttps::options($local, $etag === null ? [] : ["If-None-Match: {$etag}"], $this->caFile));
        $ok = curl_exec($curl);
        if ($tooLarge) {
            throw new SyncFailed('The bundle is larger than ' . self::MAX_BYTES . ' bytes');
        }
        if ($ok !== true) {
            throw new SyncFailed("GET {$local->cloudUrl}/v1/bundle failed: " . curl_error($curl));
        }

        return [(int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $body, $received];
    }
}
