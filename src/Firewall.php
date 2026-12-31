<?php

declare(strict_types=1);

namespace Brama;

final class Firewall
{
    private function __construct(
        private readonly ?Override $override,
        private readonly ?Whitelist $whitelist,
        private readonly ?Blacklist $blacklist,
        private readonly ?Greylist $greylist,
        private readonly ?Country $country,
        private readonly ?GeoIp $geo,
        private readonly ?Limit $limit,
        private readonly ?BadBehavior $badBehavior,
        /** @var array{threshold: int, count_time: int, ban_time: int}|null */
        private readonly ?array $challengeBan,
        private readonly CounterStore $store,
        private readonly SecurityMode $mode,
        /** @var array<string, int> */
        private readonly array $unbans,
        /** @var array<string, int> */
        private readonly array $challengeUnbans,
    ) {
    }

    public static function fromRules(Rules $rules, CounterStore $store, ?Crawlers $crawlers = null, ?GeoIp $geo = null): self
    {
        $section = $rules->section(...);

        return new self(
            ($override = $section('override')) !== null ? Override::fromSection($override) : null,
            ($whitelist = $section('whitelist')) !== null ? Whitelist::fromSection($whitelist, $crawlers) : null,
            ($blacklist = $section('blacklist')) !== null ? Blacklist::fromSection($blacklist, $crawlers) : null,
            ($greylist = $section('greylist')) !== null ? new Greylist(AccessList::fromSection($greylist), $crawlers) : null,
            ($country = $section('country')) !== null ? new Country($country['allow'], $country['block']) : null,
            $geo,
            ($limit = $section('limit')) !== null ? Limit::fromSection($limit) : null,
            ($badBehavior = $section('badbehavior')) !== null ? BadBehavior::fromSection($badBehavior) : null,
            $section('challenge_ban'),
            $store,
            $rules->mode,
            $section('unbans') ?? [],
            $section('challenge_unbans')['times'] ?? [],
        );
    }

    public function decide(Request $request, ErrorCounter $errors, bool $recordHit = true): ?Decision
    {
        return $this->override?->check($request, $errors)
            ?? $this->whitelist?->check($request, $errors, $this->geo)
            ?? Ban::check($request, $this->store, $errors, $this->mode, $this->unbans)
            ?? $this->blacklist?->check($request, $errors, $this->geo)
            ?? $this->greylist?->check($request, $errors, $this->geo)
            ?? $this->country?->check($request, $errors, $this->geo)
            ?? $this->limit($request, $errors, $recordHit);
    }

    public function limit(Request $request, ErrorCounter $errors, bool $recordHit = true): ?Decision
    {
        return $this->limit?->check($request, $this->store, $errors, $recordHit);
    }

    public function rejectChallengeAnswer(Request $request, CounterStore $counters, ErrorCounter $errors, int $now): ?Decision
    {
        $ip = $request->ip;
        if ($ip === null || $this->challengeBan === null || $this->mode !== SecurityMode::Block) {
            return null;
        }

        ['threshold' => $threshold, 'count_time' => $window, 'ban_time' => $duration] = $this->challengeBan;
        // A synced unban starts a new counting window for the address on every agent.
        $unban = Ban::unbanTime($ip, $this->challengeUnbans) ?? Ban::unbanTime($ip, $this->unbans);
        $key = "challenge-incorrect:{$ip}:0";
        try {
            $count = $counters->hit($key, $window, $threshold, $now, since: $unban);
            if ($count < $threshold) {
                return null;
            }
            $existing = Ban::check($request, $this->store, $errors, $this->mode, $this->unbans);
            if ($existing !== null) {
                return $existing;
            }
            $cause = [
                'cause' => 'incorrect_challenge_answers',
                'date' => (string) $now,
                'counter' => (string) $count,
                'threshold' => (string) $threshold,
                'count_time' => (string) $window,
                'ban_time' => (string) $duration,
            ];
            Ban::add($ip, $duration, $cause, $this->store, $this->mode);

            return Decision::block(Ban::REASON, 'ban', $cause);
        } catch (StoreException) {
            $errors->increment('store_failed');

            return null;
        }
    }

    public function afterResponse(Request $request, ?Decision $decision, int $status, ErrorCounter $errors): void
    {
        if ($decision?->blocks === false || $decision?->reason === Ban::REASON
            || ($decision?->reason === Antibot::REFUSED_POST && $this->mode === SecurityMode::Block)) {
            return;
        }

        $this->badBehavior?->count($request, $status, $this->store, $errors, $this->mode, $this->unbans);
    }
}
