<?php

declare(strict_types=1);

namespace Brama\Sync;

use Brama\CloudHttps;
use Brama\LocalSettings;

/** Downloads from Brama Cloud with the site key, through the curl extension. */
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
        return $this->get($local, '/v1/bundle', self::MAX_BYTES, $etag);
    }

    /** @throws SyncFailed */
    public function database(LocalSettings $local, string $sha256, int $size): string
    {
        $path = '/v1/databases/' . $sha256;
        [$status, $body] = $this->get($local, $path, $size, null);
        if ($status !== 200) {
            throw new SyncFailed("GET {$path} answered {$status}");
        }

        return $body;
    }

    /** @return array{int, string, ?string} */
    private function get(LocalSettings $local, string $path, int $limit, ?string $etag): array
    {
        $body = '';
        $tooLarge = false;
        $received = null;
        $curl = curl_init($local->cloudUrl . $path);
        curl_setopt_array($curl, [
            CURLOPT_HTTPGET => true,
            CURLOPT_ENCODING => 'gzip',
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_SECONDS,
            CURLOPT_TIMEOUT => self::TOTAL_SECONDS,
            // The limit is on the decompressed bytes, so a small gzip body cannot fill memory.
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$body, &$tooLarge, $limit): int {
                if (\strlen($body) + \strlen($chunk) > $limit) {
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
            $subject = $path === '/v1/bundle' ? 'The bundle' : "The database at {$path}";
            throw new SyncFailed("{$subject} is larger than {$limit} bytes");
        }
        if ($ok !== true) {
            throw new SyncFailed("GET {$local->cloudUrl}{$path} failed: " . curl_error($curl));
        }

        return [(int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $body, $received];
    }
}
