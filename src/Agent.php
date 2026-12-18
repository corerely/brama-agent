<?php

declare(strict_types=1);

namespace Brama;

final class Agent
{
    private function __construct(
        private readonly Firewall $firewall,
        private readonly Request $request,
        private readonly ErrorCounter $errors,
        private readonly EventLog $events,
        private readonly Stats $stats,
        public readonly SecurityMode $mode,
        public readonly ?Decision $decision,
        public readonly ?string $incidentId,
        private readonly int $time,
    ) {
    }

    /** @param array<string, mixed> $server */
    public static function run(Paths $paths, ErrorCounter $errors, ?CounterStore $store, array $server): ?self
    {
        if (is_file($paths->killSwitch())) {
            return null;
        }

        $rules = Rules::load($paths);
        if ($rules instanceof RulesError) {
            $errors->increment($rules->value);

            return null;
        }

        $store ??= CounterStores::choose(RedisStore::fromRules($rules, $paths), $paths, $errors);
        $request = Request::fromServer($server, RealIp::fromSection($rules->section('real_ip')), $errors);
        $firewall = Firewall::fromRules($rules, $store);

        $decision = $firewall->decide($request, $errors);

        return new self(
            $firewall,
            $request,
            $errors,
            EventLog::fromRules($rules, $paths),
            new Stats($paths->statsLog()),
            $rules->mode,
            $decision,
            $decision?->blocks === true ? bin2hex(random_bytes(16)) : null,
            time(),
        );
    }

    public function block(): ?Decision
    {
        return $this->mode === SecurityMode::Block && $this->decision?->blocks === true ? $this->decision : null;
    }

    public function blockPage(): ?BlockPage
    {
        $block = $this->block();

        return $block === null ? null : BlockPage::for($block, (string) $this->incidentId, $this->request->ip, $this->time);
    }

    public function afterResponse(int $status, ?int $now = null): void
    {
        $this->stats->record($this->mode, $this->decision, $now ?? time(), $this->errors);

        if ($this->decision?->blocks === true) {
            $this->events->record($this->request, $this->decision, $status, $this->mode, (string) $this->incidentId, $this->time, $this->errors);
        }

        $this->firewall->afterResponse($this->request, $this->decision, $status, $this->errors);
    }
}
