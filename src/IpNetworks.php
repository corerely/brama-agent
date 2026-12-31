<?php

declare(strict_types=1);

namespace Brama;

/**
 * A set of IP addresses and CIDR ranges, IPv4 and IPv6.
 *
 * As in resty.ipmatcher: addresses are parsed by inet_pton, so IPv4 with leading zeros is
 * invalid; IPv6 may be written in brackets; host bits below the mask are ignored; and an
 * IPv4-mapped address such as ::ffff:10.0.0.1 is IPv6 and does not match 10.0.0.0/8.
 * Unlike ipmatcher, a mask outside 0-32 or 0-128 is rejected instead of misread.
 */
final class IpNetworks
{
    /** @var array<int, array<int, array<string, true>>> */
    private array $prefixes = [4 => [], 16 => []];

    /**
     * @param list<string> $networks
     * @throws \InvalidArgumentException
     */
    public function __construct(array $networks)
    {
        foreach ($networks as $network) {
            $this->add(...self::parseNetwork($network));
        }
    }

    /**
     * @param list<string> $networks
     * @return array{compiled: array<int, array<int, array<string, true>>>, invalid: list<string>}
     */
    public static function compile(array $networks): array
    {
        $set = new self([]);
        $invalid = [];
        foreach ($networks as $network) {
            try {
                $set->add(...self::parseNetwork($network));
            } catch (\InvalidArgumentException) {
                $invalid[] = $network;
            }
        }

        return ['compiled' => $set->prefixes, 'invalid' => $invalid];
    }

    /** @param array<int, array<int, array<string, true>>> $compiled */
    public static function fromCompiled(array $compiled): self
    {
        $set = new self([]);
        $set->prefixes = $compiled + $set->prefixes;

        return $set;
    }

    /** A public address in binary form, with IPv4-mapped IPv6 reduced to IPv4. */
    public static function publicAddress(?string $ip): ?string
    {
        $binary = $ip === null ? false : @inet_pton($ip);
        if ($binary === false) {
            return null;
        }
        if (str_starts_with($binary, "\0\0\0\0\0\0\0\0\0\0\xFF\xFF")) {
            $binary = substr($binary, 12);
            $ip = inet_ntop($binary);
        }
        static $special;
        $special ??= new self([
            '100.64.0.0/10', '192.0.0.0/24', '192.0.2.0/24', '198.18.0.0/15', '198.51.100.0/24',
            '203.0.113.0/24', '224.0.0.0/4', '2001:2::/48', '2001:10::/28', '2001:20::/28',
            '2001:db8::/32', '3fff::/20',
        ]);
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false
            || $special->containsBinary($binary)) {
            return null;
        }

        return \strlen($binary) === 4 || (\ord($binary[0]) & 0xE0) === 0x20 ? $binary : null;
    }

    public function isEmpty(): bool
    {
        return array_filter($this->prefixes) === [];
    }

    public function contains(string $ip): bool
    {
        $binary = self::toBinary($ip);

        return $binary !== null && $this->containsBinary($binary);
    }

    public function containsBinary(string $binary): bool
    {
        foreach ($this->prefixes[\strlen($binary)] ?? [] as $mask => $prefixes) {
            if (isset($prefixes[bin2hex(self::prefix($binary, $mask))])) {
                return true;
            }
        }

        return false;
    }

    private function add(string $address, int $mask): void
    {
        $this->prefixes[\strlen($address)][$mask][bin2hex(self::prefix($address, $mask))] = true;
    }

    /** @return array{string, int} */
    private static function parseNetwork(string $network): array
    {
        $slash = strpos($network, '/');
        $address = self::toBinary($slash === false ? $network : substr($network, 0, $slash));
        if ($address === null) {
            throw new \InvalidArgumentException("Not an IP address or network: {$network}");
        }

        $maxMask = \strlen($address) * 8;
        if ($slash === false) {
            return [$address, $maxMask];
        }

        $mask = substr($network, $slash + 1);
        if (!ctype_digit($mask) || (int) $mask > $maxMask) {
            throw new \InvalidArgumentException("Invalid mask in network: {$network}");
        }

        return [$address, (int) $mask];
    }

    private static function toBinary(string $ip): ?string
    {
        if (str_contains($ip, ':') && str_starts_with($ip, '[') && str_ends_with($ip, ']')) {
            $ip = substr($ip, 1, -1);
        }

        $binary = @inet_pton($ip);

        return $binary === false ? null : $binary;
    }

    private static function prefix(string $binary, int $mask): string
    {
        $fullBytes = intdiv($mask, 8);
        $prefix = substr($binary, 0, $fullBytes);

        $bits = $mask % 8;
        if ($bits !== 0) {
            $prefix .= \chr(\ord($binary[$fullBytes]) & (0xFF << (8 - $bits)) & 0xFF);
        }

        return $prefix;
    }
}
