<?php

declare(strict_types=1);

namespace Brama;

/** Only the rule, type and independent attempt ID cross the reporting boundary. */
final class ChallengeReport
{
    /** @var array<string, string> */
    private array $match = [];

    /** @var list<Decision> */
    private array $outcomes = [];

    private ?Decision $delivery = null;

    /** Whether the request answers a challenge the agent issued, so that it loads no page itself. */
    public bool $answer = false;

    public function matched(string $type, string $rule): void
    {
        $this->match = ['rule' => $rule, 'type' => $type];
    }

    public function issued(string $attempt): void
    {
        $this->delivery = $this->outcome('challenge_issued', $attempt);
    }

    public function solved(?string $attempt): void
    {
        $this->delivery = $this->outcome('challenge_solved', $attempt);
    }

    public function rejected(?string $attempt, bool $expired): void
    {
        $this->outcomes[] = $this->outcome($expired ? 'challenge_expired' : 'challenge_failed', $attempt);
    }

    public function delivered(): void
    {
        if ($this->delivery !== null) {
            $this->outcomes[] = $this->delivery;
            $this->delivery = null;
        }
    }

    public function error(): void
    {
        $this->delivery = null;
        $this->outcomes[] = $this->outcome('challenge_error');
    }

    public function ruleError(string $type, string $rule): void
    {
        $this->outcomes[] = Decision::allow('challenge_error', Stats::ALLOWED, ['rule' => $rule, 'type' => $type]);
    }

    /** @return list<Decision> */
    public function outcomes(): array
    {
        return $this->outcomes;
    }

    private function outcome(string $reason, ?string $attempt = null): Decision
    {
        $data = $attempt === null ? $this->match : $this->match + ['attempt' => $attempt];

        return Decision::allow($reason, Stats::ALLOWED, $data);
    }
}
