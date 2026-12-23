<?php

declare(strict_types=1);

namespace Brama;

final class ChallengeGate
{
    /**
     * @param array<string, mixed> $form
     * @param array<string, mixed> $cookies
     */
    public static function authenticatesAnswer(
        Rules $rules,
        Request $request,
        string $host,
        array $form,
        array $cookies,
        int $now,
    ): bool {
        $token = self::value($form, ChallengeAttempt::FIELD);
        if ($rules->mode !== SecurityMode::Block || $request->method !== 'POST' || $token === null || \count($form) > 2) {
            return false;
        }

        $sessions = ChallengeSession::fromRules($rules);
        $attempt = $sessions?->readAttempt($request, $host, $token, $now);

        if ($attempt?->canSolve !== true || !$sessions->acceptsProbe($attempt, self::value($cookies, ChallengeAttempt::COOKIE))) {
            return false;
        }
        return match ($attempt->type) {
            'cookie' => \count($form) === 1,
            'javascript' => JavaScriptChallenge::accepts($token, self::value($form, JavaScriptChallenge::FIELD)),
            'captcha' => $sessions->acceptsCaptcha($attempt, self::value($form, CaptchaChallenge::FIELD)),
            default => false,
        };
    }

    /**
     * @param array<string, mixed> $form
     * @param array<string, mixed> $cookies
     */
    public static function evaluate(
        Rules $rules,
        Request $request,
        string $host,
        array $form,
        array $cookies,
        CounterStore $store,
        ErrorCounter $errors,
        int $now,
        ?Firewall $firewall = null,
        ?ChallengeReport $report = null,
        ?CounterStore $clients = null,
    ): ChallengePage|ChallengeCookie|Decision|null {
        $token = $request->method === 'POST' ? self::value($form, ChallengeAttempt::FIELD) : null;
        $section = $rules->section('antibot');
        if ($token === null && ($section === null || !$request->canBeChallenged())) {
            return self::ordinaryPost($rules, $request, $host, $cookies, $clients, $errors, $now);
        }

        $target = self::location((string) $request->requestUri);
        $sessions = null;
        $attempt = null;
        if ($token !== null) {
            $sessions = ChallengeSession::fromRules($rules);
            $attempt = $sessions?->readAttempt($request, $host, $token, $now);
            if ($attempt === null) {
                return self::ordinaryPost($rules, $request, $host, $cookies, $clients, $errors, $now);
            }
        }

        if ($attempt !== null && $report !== null) {
            $report->answer = true;
        }
        $retry = $attempt !== null && self::value($form, ChallengeAttempt::RETRY) === '1';
        $antibot = $section === null ? null : Antibot::fromSection($section);
        $passCookie = self::value($cookies, ChallengeCookie::NAME);
        if ($passCookie !== null) {
            $sessions ??= ChallengeSession::fromRules($rules);
        }
        $pass = $sessions?->resume($passCookie, $request, $host, $now);
        $match = $antibot?->match($request, $store, $errors, $now, $attempt?->type, $report, $attempt?->rule, retry: $retry, pass: $pass, clients: $clients);
        $activation = $match['activation'] ?? null;
        if ($attempt !== null && ($rules->mode !== SecurityMode::Block || $match === null || $activation !== $attempt->activation)) {
            return ChallengePage::resume($target);
        }
        if ($match === null) {
            return $rules->mode === SecurityMode::Block ? $pass?->renewal : null;
        }

        $report?->matched($match['type'], $match['rule']);
        if (Antibot::satisfies($pass, $match['type']) && ($activation === null || $pass->activation === $activation)) {
            return $attempt === null ? $pass->renewal : ChallengePage::resume($target, $pass->renewal);
        }
        if ($rules->mode === SecurityMode::Detect) {
            unset($match['activation']);

            return Decision::allow(Antibot::WOULD_CHALLENGE, Antibot::WOULD_CHALLENGE, $match);
        }
        $sessions ??= ChallengeSession::fromRules($rules);
        if ($sessions === null) {
            return self::unavailable($errors, $report);
        }

        $probe = self::value($cookies, ChallengeAttempt::COOKIE);
        if ($attempt !== null && !$retry) {
            if (!$attempt->canSolve || !$sessions->acceptsProbe($attempt, $probe)) {
                $report?->rejected($attempt->reportId, $attempt->expired);

                return ChallengePage::retry($token, ChallengePresentation::forRequest($rules, $request->acceptLanguage));
            }
            if ($attempt->type === 'captcha') {
                $answer = self::value($form, CaptchaChallenge::FIELD);
                if (!$sessions->acceptsCaptcha($attempt, $answer)) {
                    $ban = self::rejectAnswer($attempt, $answer, $request, $store, $errors, $now, $firewall, $report);

                    if ($ban !== null) {
                        return $ban;
                    }
                    $presentation = ChallengePresentation::forRequest($rules, $request->acceptLanguage);
                    if ($antibot->match($request, $store, $errors, $now, $attempt->type, $report, $attempt->rule, retry: true, pass: $pass, clients: $clients) === null) {
                        return ChallengePage::retry($token, $presentation);
                    }

                    return self::captcha($sessions, $request, $host, $probe, $now, $errors, $report, $activation, $match['rule'], $presentation, incorrect: true);
                }
            }
            if ($attempt->type === 'javascript') {
                $answer = self::value($form, JavaScriptChallenge::FIELD);
                if (!JavaScriptChallenge::accepts($token, $answer)) {
                    $ban = self::rejectAnswer($attempt, $answer, $request, $store, $errors, $now, $firewall, $report);

                    return $ban ?? ChallengePage::retry($token, ChallengePresentation::forRequest($rules, $request->acceptLanguage));
                }
            }
            $cookie = $sessions->issue($request, $host, $match['type'], $now, $activation);

            if ($cookie === null) {
                return self::unavailable($errors, $report);
            }
            $report?->solved($attempt->reportId);

            return ChallengePage::resume($target, $cookie);
        }

        $presentation = ChallengePresentation::forRequest($rules, $request->acceptLanguage);
        if ($match['type'] === 'captcha') {
            return self::captcha($sessions, $request, $host, $probe, $now, $errors, $report, $activation, $match['rule'], $presentation);
        }
        $pending = $sessions->startAttempt($request, $host, $match['type'], $probe, $now, activation: $activation, rule: $match['rule']);

        if ($pending === null) {
            return self::unavailable($errors, $report);
        }

        $report?->issued($pending['report_id']);

        return $match['type'] === 'javascript'
            ? ChallengePage::javascript($pending['token'], $pending['probe'], $sessions->solveTime, $presentation)
            : ChallengePage::cookie($pending['token'], $pending['probe'], $presentation);
    }

    /** @param array<string, mixed> $cookies */
    private static function ordinaryPost(
        Rules $rules,
        Request $request,
        string $host,
        array $cookies,
        ?CounterStore $clients,
        ErrorCounter $errors,
        int $now,
    ): ?Decision {
        $section = $rules->section('antibot');
        if ($clients === null || !isset($section['automatic']) || $request->method !== 'POST') {
            return null;
        }
        // Without sessions no one could earn the pass that lifts a refusal.
        $sessions = ChallengeSession::fromRules($rules);
        if ($sessions === null) {
            return null;
        }
        $pass = $sessions->resume(self::value($cookies, ChallengeCookie::NAME), $request, $host, $now);
        $refusal = Antibot::fromSection($section)->refusal($request, $clients, $errors, $now, $pass);

        return $refusal === null ? null : Decision::block(Antibot::REFUSED_POST, Antibot::REFUSED_POST, $refusal);
    }

    private static function rejectAnswer(
        ChallengeAttempt $attempt,
        ?string $answer,
        Request $request,
        CounterStore $store,
        ErrorCounter $errors,
        int $now,
        ?Firewall $firewall,
        ?ChallengeReport $report,
    ): ?Decision {
        $report?->rejected($attempt->reportId, false);

        return $answer !== null && trim($answer) !== ''
            ? $firewall?->rejectChallengeAnswer($request, $store, $errors, $now)
            : null;
    }

    private static function captcha(
        ChallengeSession $sessions,
        Request $request,
        string $host,
        ?string $probe,
        int $now,
        ErrorCounter $errors,
        ?ChallengeReport $report,
        ?string $activation,
        string $rule,
        ChallengePresentation $presentation,
        bool $incorrect = false,
    ): ?ChallengePage {
        $captcha = CaptchaChallenge::generate();
        if ($captcha === null) {
            return self::unavailable($errors, $report);
        }
        $pending = $sessions->startAttempt($request, $host, 'captcha', $probe, $now, $captcha['answer'], $activation, $rule);

        if ($pending === null) {
            return self::unavailable($errors, $report);
        }
        $report?->issued($pending['report_id']);

        return ChallengePage::captcha($pending['token'], $pending['probe'], $captcha['png'], $incorrect, $presentation);
    }

    private static function unavailable(ErrorCounter $errors, ?ChallengeReport $report): ?ChallengePage
    {
        $errors->increment('challenge_failed');
        $report?->error();

        return null;
    }

    /** The request target as a Location that stays on this host whatever the client sent. */
    private static function location(string $target): string
    {
        $path = preg_replace('~^[a-z][a-z0-9+.-]*://[^/?#]*~i', '', $target);
        $path = preg_replace_callback('~[^\x21-\x7e]|[#\\\\]~', static fn (array $match): string => rawurlencode($match[0]), $path);

        return '/' . ltrim($path, '/');
    }

    /** @param array<string, mixed> $values */
    private static function value(array $values, string $key): ?string
    {
        return \is_string($values[$key] ?? null) ? $values[$key] : null;
    }
}
