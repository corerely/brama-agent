<?php

declare(strict_types=1);

namespace Brama;

final class Firewall
{
    private function __construct(
        private readonly ?Override $override,
        private readonly ?Whitelist $whitelist,
        private readonly ?Blacklist $blacklist,
        private readonly ?Limit $limit,
        private readonly ?BadBehavior $badBehavior,
        private readonly CounterStore $store,
        private readonly SecurityMode $mode,
        /** @var array<string, int> */
        private readonly array $unbans,
    ) {
    }

    public static function fromRules(Rules $rules, CounterStore $store): self
    {
        $section = $rules->section(...);

        return new self(
            ($override = $section('override')) !== null ? Override::fromSection($override) : null,
            ($whitelist = $section('whitelist')) !== null ? Whitelist::fromSection($whitelist) : null,
            ($blacklist = $section('blacklist')) !== null ? Blacklist::fromSection($blacklist) : null,
            ($limit = $section('limit')) !== null ? Limit::fromSection($limit) : null,
            ($badBehavior = $section('badbehavior')) !== null ? BadBehavior::fromSection($badBehavior) : null,
            $store,
            $rules->mode,
            $section('unbans') ?? [],
        );
    }

    public function decide(Request $request, ErrorCounter $errors): ?Decision
    {
        return $this->override?->check($request, $errors)
            ?? $this->whitelist?->check($request, $errors)
            ?? Ban::check($request, $this->store, $errors, $this->mode, $this->unbans)
            ?? $this->blacklist?->check($request, $errors)
            ?? $this->limit?->check($request, $this->store, $errors);
    }

    public function afterResponse(Request $request, ?Decision $decision, int $status, ErrorCounter $errors): void
    {
        if ($decision?->blocks === false || $decision?->reason === Ban::REASON) {
            return;
        }

        $this->badBehavior?->count($request, $status, $this->store, $errors, $this->mode, $this->unbans);
    }
}
