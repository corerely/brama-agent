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
