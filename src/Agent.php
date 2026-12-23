<?php

declare(strict_types=1);

namespace Brama;

final class Agent
{
    private bool $challengeSent = false;
    private ?Decision $deliveryLimit = null;
    private ?string $deliveryIncidentId = null;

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
        private readonly ?Decision $observation,
        private readonly ChallengePage|ChallengeCookie|null $challenge,
        private readonly ?ChallengeReport $challengeReport,
        private readonly bool $unchargedSubmission,
        /** @var array<string, mixed>|null */
        private readonly ?array $antibot,
        private readonly CounterStore $store,
        private readonly PageLoads $pageLoads,
        /** Whether the request reached antibot, and did not answer a challenge. */
        private readonly bool $reachedAntibot,
    ) {
    }

    /**
     * @param array<string, mixed> $server
     * @param array<string, mixed> $form
     * @param array<string, mixed> $cookies
     */
    public static function run(
        Paths $paths,
        ErrorCounter $errors,
        ?CounterStore $store,
        array $server,
        array $form = [],
        array $cookies = [],
    ): ?self {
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

        $now = time();
        $host = $server['HTTP_HOST'] ?? '';
        // The original page request already used a hit. Still enforce the rate window
        // before evaluating the answer, and charge the POST if it reaches the application.
        $submission = isset($form[ChallengeAttempt::FIELD]) && $rules->section('limit') !== null && Guard::run(
            static fn (): bool => ChallengeGate::authenticatesAnswer($rules, $request, $host, $form, $cookies, $now),
        ) === true;
        $decision = $firewall->decide($request, $errors, recordHit: !$submission);
        $passedChecks = $decision === null;
        $challenge = null;
        $challengeReport = null;
        if ($decision === null && ($rules->section('antibot') !== null
            || ($form !== [] && isset($form[ChallengeAttempt::FIELD])))) {
            $challengeReport = new ChallengeReport();
            // Aggregate windows share a hot key across workers. Use the locked file store
            // without Redis, since APCu's sliding update is a separate fetch and write.
            $aggregateStore = $store instanceof ApcuStore ? new FileStore($paths->countersDir()) : $store;
            $challenge = Guard::run(
                static fn () => ChallengeGate::evaluate($rules, $request, $host, $form, $cookies, $aggregateStore, $errors, $now, $firewall, $challengeReport, $store),
                static function () use ($errors, $challengeReport): void {
                    $errors->increment('challenge_failed');
                    $challengeReport->error();
                },
            );
        }
        if ($submission && $decision === null && $challenge === null) {
            $decision = $firewall->limit($request, $errors);
        }
        $observation = null;
        if ($challenge instanceof Decision) {
            if ($challenge->blocks) {
                $decision = $challenge;
            } else {
                $observation = $challenge;
            }
            $challenge = null;
        }

        return new self(
            $firewall,
            $request,
            $errors,
            EventLog::fromRules($rules, $paths),
            new Stats($paths->statsLog()),
            $rules->mode,
            $decision,
            ($decision?->blocks === true || $observation !== null) ? bin2hex(random_bytes(16)) : null,
            $now,
            $observation,
            $challenge,
            $challengeReport,
            $submission,
            $rules->section('antibot'),
            $store,
            new PageLoads($paths->pageLoadsLog()),
            $passedChecks && $challengeReport?->answer !== true,
        );
    }

    public function block(): ?Decision
    {
        $decision = $this->decision ?? $this->deliveryLimit;

        return $this->mode === SecurityMode::Block && $decision?->blocks === true ? $decision : null;
    }

    public function blockPage(): ?BlockPage
    {
        $block = $this->block();

        return $block === null ? null : BlockPage::for($block, (string) ($this->incidentId ?? $this->deliveryIncidentId), $this->request->ip, $this->time);
    }

    public function sendChallenge(): bool
    {
        if ($this->challenge === null) {
            return false;
        }

        $sent = Guard::run(fn (): bool => $this->challenge->send());
        if ($sent !== true) {
            $this->errors->increment('challenge_failed');
            $this->challengeReport?->error();
            if ($this->unchargedSubmission && $this->challenge instanceof ChallengePage) {
                $this->deliveryLimit = $this->firewall->limit($this->request, $this->errors);
                if ($this->deliveryLimit !== null) {
                    $this->deliveryIncidentId = bin2hex(random_bytes(16));
                }
            }

            return false;
        }
        $this->challengeReport?->delivered();
        $this->challengeSent = $this->challenge instanceof ChallengePage;

        return $this->challengeSent;
    }

    public function afterResponse(int $status, ?int $now = null): void
    {
        $decision = $this->decision ?? $this->deliveryLimit;
        $outcome = $decision ?? $this->observation;
        $this->stats->record($this->mode, $outcome, $now ?? time(), $this->errors);

        // A challenged or refused page load counts too: the user agent signal would otherwise end
        // a burst by challenging it.
        if ($this->reachedAntibot && isset($this->antibot['automatic']) && Antibot::fromSection($this->antibot)->isPageLoad($this->request, $this->errors)) {
            $this->pageLoads->record($this->request->userAgent, $now ?? time(), $this->errors);
        }

        if ($outcome?->blocks === true || $this->observation !== null) {
            $this->events->record($this->request, $outcome, $status, $this->mode, (string) ($this->incidentId ?? $this->deliveryIncidentId), $this->time, $this->errors);
        }

        foreach ($this->challengeReport?->outcomes() ?? [] as $challengeOutcome) {
            $this->events->record($this->request, $challengeOutcome, $status, $this->mode, bin2hex(random_bytes(16)), $this->time, $this->errors);
        }

        if (!$this->challengeSent) {
            $this->firewall->afterResponse($this->request, $decision, $status, $this->errors);
            if ($decision === null && isset($this->antibot['automatic'])) {
                Antibot::fromSection($this->antibot)->countResponse($this->request, $status, $this->store, $this->errors, $this->time);
            }
        }
    }
}
