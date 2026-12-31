<?php

declare(strict_types=1);

namespace Brama;

final class GeoIp
{
    /** @var array<string, int|string|false|null> */
    private array $values = [];
    private ?string $ip = null;
    private ?string $address = null;

    /** @param array<mixed> $databases */
    public function __construct(
        private readonly Paths $paths,
        private readonly array $databases,
    ) {
    }

    /** @return array{country?: string, asn?: int} */
    public function eventFields(?string $ip, bool $anonymizeIp, ErrorCounter $errors): array
    {
        $country = $this->value('country', $ip, $errors, required: false);
        $asn = $anonymizeIp ? null : $this->value('asn', $ip, $errors, required: false);

        return (\is_string($country) ? ['country' => $country] : [])
            + (\is_int($asn) ? ['asn' => $asn] : []);
    }

    public function country(?string $ip, ErrorCounter $errors): ?string
    {
        $country = $this->value('country', $ip, $errors, required: true);

        return \is_string($country) ? $country : null;
    }

    /** Null for an unknown ASN, false when the database is unavailable. */
    public function asn(?string $ip, ErrorCounter $errors): int|false|null
    {
        $asn = $this->value('asn', $ip, $errors, required: true);

        return \is_string($asn) ? null : $asn;
    }

    private function value(string $kind, ?string $ip, ErrorCounter $errors, bool $required): int|string|false|null
    {
        if ($ip !== $this->ip) {
            $this->ip = $ip;
            $this->address = self::address($ip);
            $this->values = [];
        }
        if ((!$required && !array_key_exists($kind, $this->databases))
            || ($this->address === null && (!$required || $kind === 'country'))) {
            return null;
        }
        if (!array_key_exists($kind, $this->values)) {
            try {
                $this->values[$kind] = $this->read($kind, $this->address);
            } catch (\RuntimeException) {
                $errors->increment('geo_failed');
                $this->values[$kind] = false;
            }
        }

        return $this->values[$kind];
    }

    private function read(string $kind, ?string $address): int|string|null
    {
        $entry = GeoDatabase::manifest($this->databases[$kind] ?? null);
        $file = $entry === null ? false : @fopen($this->paths->database($entry['sha256']), 'rb');
        if ($file === false) {
            throw new \RuntimeException('Cannot open GeoIP database');
        }

        try {
            $header = @fread($file, GeoDatabase::HEADER_BYTES);
            $counts = GeoDatabase::header($header === false ? '' : $header, $kind, $entry['size']);
            if ($counts === null || (@fstat($file)['size'] ?? null) !== $entry['size']) {
                throw new \RuntimeException('Invalid GeoIP database header or size');
            }

            if ($address === null) {
                return null;
            }

            $width = \strlen($address);
            $recordSize = $width + 4;
            $start = GeoDatabase::HEADER_BYTES + ($width === 4 ? 0 : $counts['ipv4'] * 8);
            $first = 0;
            $last = ($width === 4 ? $counts['ipv4'] : $counts['ipv6']) - 1;
            $value = "\0\0\0\0";
            while ($first <= $last) {
                $middle = intdiv($first + $last, 2);
                $record = @fseek($file, $start + $middle * $recordSize) === 0 ? @fread($file, $recordSize) : false;
                if ($record === false || \strlen($record) !== $recordSize) {
                    throw new \RuntimeException('Cannot read GeoIP database record');
                }

                if (strcmp(substr($record, 0, $width), $address) <= 0) {
                    $value = substr($record, $width);
                    $first = $middle + 1;
                } else {
                    $last = $middle - 1;
                }
            }
        } finally {
            fclose($file);
        }

        if ($value === "\0\0\0\0") {
            return null;
        }
        if ($kind === 'asn') {
            return unpack('N', $value)[1];
        }
        if (preg_match('/^[A-Z]{2}\x00\x00$/D', $value) !== 1) {
            throw new \RuntimeException('Invalid GeoIP country record');
        }

        return $value === "ZZ\0\0" ? null : substr($value, 0, 2);
    }

    private static function address(?string $ip): ?string
    {
        $address = IpNetworks::publicAddress($ip);

        return $address !== null && \strlen($address) === 16 ? substr($address, 0, 8) : $address;
    }
}
