<?php

declare(strict_types=1);

namespace Brama;

final class Ban
{
    public const REASON = 'bad behavior';

    /**
     * The unbans as the rules hold them: the latest unban time of each address, written as
     * inet_ntop writes it. An entry that is not an address is left out on its own.
     *
     * @param list<array{ip: string, time: int}> $unbans
     * @return array<string, int>
     */
    public static function compileUnbans(array $unbans): array
    {
        $latest = [];
        foreach ($unbans as $unban) {
            $ip = self::normalize($unban['ip']);
            if ($ip !== null) {
                $latest[$ip] = max($unban['time'], $latest[$ip] ?? $unban['time']);
            }
        }
        ksort($latest, SORT_STRING);

        return $latest;
    }

    /** @param array<string, int> $unbans the rules' unbans section */
    public static function check(Request $request, CounterStore $store, ErrorCounter $errors, SecurityMode $mode, array $unbans): ?Decision
    {
        if ($request->ip === null) {
            return null;
        }

        try {
            $data = self::banned($request->ip, $store, SecurityMode::Block, $unbans);
            if ($data === null && $mode === SecurityMode::Detect) {
                $data = self::banned($request->ip, $store, SecurityMode::Detect, $unbans);
            }
        } catch (StoreException) {
            $errors->increment('store_failed');

            return null;
        }

        return $data === null ? null : Decision::block(self::REASON, 'ban', $data);
    }

    /**
     * Whether the address has a ban that no unban lifted.
     *
     * @param array<string, int> $unbans
     */
    public static function exists(string $ip, CounterStore $store, SecurityMode $mode, array $unbans): bool
    {
        return self::banned($ip, $store, $mode, $unbans) !== null;
    }

    /** @param array<string, string> $data */
    public static function add(string $ip, int $seconds, array $data, CounterStore $store, SecurityMode $mode): void
    {
        $store->set(self::key($ip, $mode), (string) json_encode($data), $seconds);
    }

    /** @return list<SecurityMode> */
    public static function remove(string $ip, CounterStore $store): array
    {
        $removed = [];
        foreach ([SecurityMode::Block, SecurityMode::Detect] as $mode) {
            if ($store->delete(self::key($ip, $mode))) {
                $removed[] = $mode;
            }
        }

        return $removed;
    }

    /**
     * The ban's data, or null when there is none or an unban of the address came after it
     * started. The address is normalised only once a ban is found, so a client that is not
     * banned pays nothing for the unbans.
     *
     * @param array<string, int> $unbans
     * @return array<string, string>|null
     */
    private static function banned(string $ip, CounterStore $store, SecurityMode $mode, array $unbans): ?array
    {
        $value = $store->get(self::key($ip, $mode));
        if ($value === null) {
            return null;
        }
        $decoded = json_decode($value, true);
        $data = \is_array($decoded) ? array_map('strval', $decoded) : [];
        if ($unbans !== []) {
            $unban = self::unbanTime($ip, $unbans);
            if ($unban !== null && (int) ($data['date'] ?? 0) < $unban) {
                return null;
            }
        }

        return $data;
    }

    /** @param array<string, int> $unbans */
    public static function unbanTime(string $ip, array $unbans): ?int
    {
        return $unbans === [] ? null : $unbans[self::normalize($ip) ?? $ip] ?? null;
    }

    private static function normalize(string $ip): ?string
    {
        $binary = @inet_pton($ip);

        return $binary === false ? null : (string) inet_ntop($binary);
    }

    private static function key(string $ip, SecurityMode $mode): string
    {
        return $mode === SecurityMode::Block ? "ban:{$ip}" : "detectban:{$ip}";
    }
}
