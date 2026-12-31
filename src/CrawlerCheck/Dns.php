<?php

declare(strict_types=1);

namespace Brama\CrawlerCheck;

/**
 * The two lookups of `brama crawlers`, around dns_get_record(), which has no timeout of its own.
 * It returns no records for a name that does not exist, and false both when no server answers
 * and when one answers with an error such as SERVFAIL or REFUSED.
 */
final class Dns
{
    /** @var (\Closure(string, int): (list<array<string, mixed>>|false))|null null when PHP cannot look up */
    private readonly ?\Closure $query;

    /** @param (\Closure(string, int): (list<array<string, mixed>>|false))|null $query in place of dns_get_record(), for the tests */
    public function __construct(?\Closure $query = null)
    {
        $this->query = $query ?? (\function_exists('dns_get_record')
            ? static fn (string $name, int $type): array|false => @dns_get_record($name, $type)
            : null);
    }

    public function available(): bool
    {
        return $this->query !== null;
    }

    /** @return list<string>|null the address's PTR names, or null when DNS gave no answer */
    public function names(string $ip): ?array
    {
        $binary = (string) inet_pton($ip);
        $reverse = \strlen($binary) === 4
            ? implode('.', array_reverse(explode('.', $ip))) . '.in-addr.arpa'
            : implode('.', str_split(strrev(bin2hex($binary)))) . '.ip6.arpa';

        return $this->lookUp($reverse, DNS_PTR, 'target');
    }

    /** @return list<string>|null the name's A or AAAA addresses, or null when DNS did not answer */
    public function addresses(string $name, bool $ipv6): ?array
    {
        return $ipv6 ? $this->lookUp($name, DNS_AAAA, 'ipv6') : $this->lookUp($name, DNS_A, 'ip');
    }

    /** @return list<string>|null */
    private function lookUp(string $name, int $type, string $field): ?array
    {
        // With the root's dot, the server's search domains are never added.
        $records = $this->query === null ? false : ($this->query)("{$name}.", $type);

        return $records === false ? null : array_values(array_filter(array_column($records, $field), is_string(...)));
    }
}
