<?php

declare(strict_types=1);

namespace Brama\SelfCheck;

final class Probe
{
    public const USER_AGENT = 'Mozilla/5.0 (compatible; BramaSelfCheck/1.0)';

    public const CACHE_BUSTER = 'brama-self-check';

    private const CONNECT_SECONDS = 5;
    private const TOTAL_SECONDS = 30;

    public function __construct(private readonly ?string $connectTo)
    {
    }

    public function get(string $url): Answer
    {
        $url .= (str_contains($url, '?') ? '&' : '?') . self::CACHE_BUSTER . '=' . bin2hex(random_bytes(8));
        $curl = curl_init($url);
        curl_setopt_array($curl, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_SECONDS,
            CURLOPT_TIMEOUT => self::TOTAL_SECONDS,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_USERAGENT => self::USER_AGENT,
            // Any encoding curl can decode, so that the body's length is the page's.
            CURLOPT_ENCODING => '',
        ]);
        if ($this->connectTo !== null) {
            curl_setopt($curl, CURLOPT_CONNECT_TO, ["::{$this->connectTo}"]);
        }
        $body = curl_exec($curl);
        if (!\is_string($body)) {
            return Answer::failed(curl_error($curl));
        }

        return Answer::received((int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $body);
    }
}
