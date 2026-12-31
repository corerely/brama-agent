<?php

declare(strict_types=1);

namespace Brama;

/**
 * The client's address, taken from a forwarding header only when the connection comes
 * from a trusted proxy.
 *
 * USE_PROXY_PROTOCOL and REAL_IP_FROM_URLS are not supported: PHP cannot read the PROXY
 * protocol, and downloaded lists would arrive through sync.
 */
final class RealIp
{
    private const IPV4_MAPPED_PREFIX = "\0\0\0\0\0\0\0\0\0\0\xFF\xFF";

    private readonly string $serverKey;

    /** @throws \InvalidArgumentException */
    public function __construct(
        private readonly IpNetworks $trusted,
        string $header = 'X-Forwarded-For',
        private readonly bool $recursive = true,
    ) {
        if ($header === 'proxy_protocol') {
            throw new \InvalidArgumentException('The PROXY protocol cannot be read from PHP');
        }
        if (preg_match('/^[A-Za-z0-9_-]+$/D', $header) !== 1) {
            throw new \InvalidArgumentException("Invalid header name: {$header}");
        }

        $this->serverKey = 'HTTP_' . strtoupper(str_replace('-', '_', $header));
    }

    /**
     * From the rules file's real_ip section, which sync compiles from local settings. No
     * section trusts no proxy.
     *
     * @param array<string, mixed>|null $section
     * @throws \InvalidArgumentException
     */
    public static function fromSection(?array $section): self
    {
        if ($section === null) {
            return new self(new IpNetworks([]));
        }

        return new self(IpNetworks::fromCompiled($section['from']), $section['header'], $section['recursive']);
    }

    /** @param array<string, mixed> $server */
    public function clientIp(array $server): ?string
    {
        $remote = $server['REMOTE_ADDR'] ?? null;
        if (!\is_string($remote)) {
            return null;
        }

        $header = $server[$this->serverKey] ?? '';
        if (!\is_string($header) || $header === '') {
            return $remote;
        }

        return $this->walk($remote, $header);
    }

    /** @param array<string, mixed> $server */
    public function isHttps(array $server): bool
    {
        $https = $server['HTTPS'] ?? null;
        if ($https === 'on' || $https === '1') {
            return true;
        }

        $remote = $server['REMOTE_ADDR'] ?? null;
        if (($server['HTTP_X_FORWARDED_PROTO'] ?? null) !== 'https' || !\is_string($remote)) {
            return false;
        }

        $binary = self::parseAddress($remote);

        return $binary !== null && $this->isTrusted($binary);
    }

    /**
     * Take addresses from the right end of the header
     * for as long as the current address is a trusted proxy. An address that does not parse
     * ends the walk and keeps the last good one. As in nginx, the header's first character is
     * never read as a separator, so ",1.2.3.4" is one invalid address.
     */
    private function walk(string $remote, string $header): string
    {
        $address = $remote;
        $binary = self::parseAddress($remote);
        $length = \strlen($header);

        do {
            if ($binary === null || !$this->isTrusted($binary)) {
                return $address;
            }

            for ($p = $length - 1; $p > 0; $p--, $length--) {
                if ($header[$p] !== ' ' && $header[$p] !== ',') {
                    break;
                }
            }
            for (; $p > 0; $p--) {
                if ($header[$p] === ' ' || $header[$p] === ',') {
                    $p++;
                    break;
                }
            }

            $binary = self::parseAddressAndPort(substr($header, $p, $length - $p));
            if ($binary === null) {
                return $address;
            }

            $address = (string) inet_ntop($binary);
            $length = $p - 1;
        } while ($this->recursive && $p > 0);

        return $address;
    }

    /** Match IPv4-mapped IPv6 addresses as IPv4. */
    private function isTrusted(string $binary): bool
    {
        if (\strlen($binary) === 16 && str_starts_with($binary, self::IPV4_MAPPED_PREFIX)) {
            $binary = substr($binary, 12);
        }

        return $this->trusted->containsBinary($binary);
    }

    /** Accept an address, "[address]", "[address]:port" or "ipv4:port". */
    private static function parseAddressAndPort(string $text): ?string
    {
        $binary = self::parseAddress($text);
        if ($binary !== null) {
            return $binary;
        }

        if (str_starts_with($text, '[')) {
            $close = strpos($text, ']');
            if ($close === false) {
                return null;
            }
            $rest = substr($text, $close + 1);
            if ($rest !== '' && !($rest[0] === ':' && self::isPort(substr($rest, 1)))) {
                return null;
            }

            return self::parseAddress(substr($text, 1, $close - 1));
        }

        $colon = strpos($text, ':');
        if ($colon === false || !self::isPort(substr($text, $colon + 1))) {
            return null;
        }

        return self::parseAddress(substr($text, 0, $colon));
    }

    /** Parse IPv4 by nginx's rules or parse IPv6. Return the binary address. */
    private static function parseAddress(string $text): ?string
    {
        $ipv4 = self::parseIpv4($text);
        if ($ipv4 !== null) {
            return $ipv4;
        }

        if (!str_contains($text, ':')) {
            return null;
        }
        $binary = @inet_pton($text);

        return $binary !== false && \strlen($binary) === 16 ? $binary : null;
    }

    /**
     * Parse four dot-separated decimal octets. Leading zeros and empty octets are
     * allowed ("1..2.3" is 1.0.2.3), and 255.255.255.255 is rejected because nginx uses that
     * value to signal failure.
     */
    private static function parseIpv4(string $text): ?string
    {
        if ($text === '' || strspn($text, '0123456789.') !== \strlen($text)) {
            return null;
        }

        $octets = explode('.', $text);
        if (\count($octets) !== 4) {
            return null;
        }

        $binary = '';
        foreach ($octets as $octet) {
            $value = $octet === '' ? 0 : (int) ltrim($octet, '0');
            if (\strlen(ltrim($octet, '0')) > 3 || $value > 255) {
                return null;
            }
            $binary .= \chr($value);
        }

        return $binary === "\xFF\xFF\xFF\xFF" ? null : $binary;
    }

    /** Parse a decimal port number from 1 to 65535. */
    private static function isPort(string $text): bool
    {
        return $text !== '' && ctype_digit($text) && (int) $text >= 1 && (int) $text <= 65535;
    }
}
