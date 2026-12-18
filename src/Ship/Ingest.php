<?php

declare(strict_types=1);

namespace Brama\Ship;

use Brama\CloudHttps;
use Brama\LocalSettings;

/** POST {BRAMA_CLOUD_URL}/ingest with the site key, through the curl extension, over HTTPS only. */
final class Ingest
{
    private const CONNECT_SECONDS = 5;
    private const TOTAL_SECONDS = 30;

    private readonly string $url;

    /** @param string|null $caFile a CA file to trust instead of the system's, for the tests' stub */
    public function __construct(private readonly LocalSettings $local, private readonly ?string $caFile = null)
    {
        $this->url = $local->cloudUrl . '/ingest';
    }

    /** @throws ShipFailed */
    public function post(string $body): int
    {
        $curl = curl_init($this->url);
        curl_setopt_array($curl, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_SECONDS,
            CURLOPT_TIMEOUT => self::TOTAL_SECONDS,
        ] + CloudHttps::options($this->local, [
            'Content-Type: application/x-ndjson',
            'Content-Encoding: gzip',
            // curl would otherwise wait up to a second for a 100 Continue on a large body.
            'Expect:',
        ], $this->caFile));
        if (!\is_string(curl_exec($curl))) {
            throw new ShipFailed("POST {$this->url} failed: " . curl_error($curl));
        }

        return (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
    }
}
