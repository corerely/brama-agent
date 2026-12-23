<?php

declare(strict_types=1);

namespace Brama;

final class BadBehavior
{
    /** @param array<int, true> $statusCodes */
    private function __construct(
        private readonly array $statusCodes,
        private readonly int $threshold,
        private readonly int $countTime,
        private readonly int $banTime,
    ) {
    }

    /**
     * Builds the rules-file section. The times are in seconds; B2.2 parses strings such as "1d".
     *
     * BunkerWeb tests BAD_BEHAVIOR_STATUS_CODES with a Lua substring match on the status. Its
     * setting only takes three-digit codes from 100 to 599, and a three-digit status can only
     * be found inside one of them, so matching each code exactly is the same. The setting also
     * accepts codes written together, such as "404500": they are read as 404 and 500, where
     * BunkerWeb would also match the status 450 across the two.
     *
     * @param int $banTime 0 bans for ever
     * @return array<string, mixed>
     */
    public static function compile(string $statusCodes, int $threshold, int $countTime, int $banTime): array
    {
        return [
            'status_codes' => self::statusCodes($statusCodes),
            'threshold' => $threshold,
            'count_time' => $countTime,
            'ban_time' => $banTime,
        ];
    }

    /** @return list<int> */
    public static function statusCodes(string $setting): array
    {
        preg_match_all('/[1-5]\d{2}/', $setting, $codes);

        return array_values(array_unique(array_map('intval', $codes[0])));
    }

    /** @param array<string, mixed> $section */
    public static function fromSection(array $section): self
    {
        return new self(
            array_fill_keys($section['status_codes'], true),
            $section['threshold'],
            $section['count_time'],
            $section['ban_time'],
        );
    }

    /** @param array<string, int> $unbans the rules' unbans section */
    public function count(Request $request, int $status, CounterStore $store, ErrorCounter $errors, SecurityMode $mode, array $unbans): void
    {
        if ($request->ip === null || !isset($this->statusCodes[$status])) {
            return;
        }

        try {
            $count = $store->hit("badbehavior:{$request->ip}", $this->countTime, $this->threshold, time());

            // Another request may have banned the client while this one ran. BunkerWeb's timer
            // checks the same, so that ban keeps its own expiry.
            if ($count < $this->threshold || Ban::exists($request->ip, $store, $mode, $unbans)) {
                return;
            }

            Ban::add($request->ip, $this->banTime, [
                'date' => (string) time(),
                'status' => (string) $status,
                'counter' => (string) $count,
                'threshold' => (string) $this->threshold,
                'count_time' => (string) $this->countTime,
                'ban_time' => (string) $this->banTime,
            ], $store, $mode);
        } catch (StoreException) {
            $errors->increment('store_failed');
        }
    }
}
