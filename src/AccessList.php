<?php

declare(strict_types=1);

namespace Brama;

final class AccessList
{
    /**
     * @param list<string> $rdns
     * @param array<int, true> $asn
     */
    private function __construct(
        private readonly IpNetworks $ip,
        private readonly Patterns $userAgent,
        private readonly Patterns $uri,
        private readonly array $rdns,
        private readonly array $asn,
    ) {
    }

    /**
     * @param array<string, list<string>> $lists
     * @return array{section: array<string, mixed>, invalid: array<string, list<string>>}
     */
    public static function compile(array $lists): array
    {
        $section = $invalid = [];
        foreach ($lists as $kind => $entries) {
            $entries = array_values(array_unique($entries));
            $result = match ($kind) {
                'ip', 'ignore_ip' => IpNetworks::compile($entries),
                'rdns', 'ignore_rdns' => self::compileSuffixes($entries),
                'asn', 'ignore_asn' => self::compileAsns($entries),
                default => Patterns::compile($entries),
            };
            $section[$kind] = $result['compiled'];
            $invalid[$kind] = $result['invalid'];
        }

        return ['section' => $section, 'invalid' => $invalid];
    }

    /**
     * @param list<string> $entries
     * @return array{compiled: list<string>, invalid: list<string>}
     */
    private static function compileSuffixes(array $entries): array
    {
        $compiled = $invalid = [];
        foreach ($entries as $suffix) {
            if (str_starts_with($suffix, '.')) {
                $compiled[] = strtolower($suffix);
            } else {
                $invalid[] = $suffix;
            }
        }

        return ['compiled' => array_values(array_unique($compiled)), 'invalid' => $invalid];
    }

    /**
     * @param list<string> $entries
     * @return array{compiled: array<int, true>, invalid: list<string>}
     */
    private static function compileAsns(array $entries): array
    {
        $compiled = $invalid = [];
        foreach ($entries as $entry) {
            if (preg_match('/^(?:ASN?)?0*([1-9][0-9]{0,9})$/Di', $entry, $parts) !== 1
                || ($asn = (int) $parts[1]) > 4294967295) {
                $invalid[] = $entry;
            } else {
                $compiled[$asn] = true;
            }
        }

        return ['compiled' => $compiled, 'invalid' => $invalid];
    }

    /** @param array<string, mixed> $section */
    public static function fromSection(array $section, string $prefix = ''): self
    {
        return new self(
            IpNetworks::fromCompiled($section[$prefix . 'ip'] ?? []),
            Patterns::fromCompiled($section[$prefix . 'user_agent'] ?? []),
            Patterns::fromCompiled($section[$prefix . 'uri'] ?? []),
            $section[$prefix . 'rdns'] ?? [],
            $section[$prefix . 'asn'] ?? [],
        );
    }

    public function isEmpty(): bool
    {
        return $this->ip->isEmpty() && $this->userAgent->isEmpty() && $this->uri->isEmpty()
            && $this->rdns === [] && $this->asn === [];
    }

    public function ip(?string $ip): bool
    {
        return $ip !== null && $this->ip->contains($ip);
    }

    public function userAgent(?string $agent, ErrorCounter $errors): ?string
    {
        return $agent === null ? null : $this->userAgent->firstMatch($agent, $errors);
    }

    public function uri(?string $uri, ErrorCounter $errors): ?string
    {
        return $uri === null ? null : $this->uri->firstMatch($uri, $errors);
    }

    public function rdns(?string $ip, ?Crawlers $crawlers, ErrorCounter $errors): ?string
    {
        if ($crawlers === null || $this->rdns === [] || $ip === null) {
            return null;
        }
        foreach ($crawlers->verifiedNames($ip, $errors) as $name) {
            foreach ($this->rdns as $suffix) {
                if (str_ends_with($name, $suffix)) {
                    return $suffix;
                }
            }
        }

        return null;
    }

    /** False means the ASN data is unavailable, so the caller can skip this rule kind. */
    public function asn(?string $ip, ?GeoIp $geo, ErrorCounter $errors): int|false|null
    {
        if ($this->asn === []) {
            return null;
        }
        $asn = $geo === null ? false : $geo->asn($ip, $errors);

        return $asn === false || (\is_int($asn) && isset($this->asn[$asn])) ? $asn : null;
    }
}
