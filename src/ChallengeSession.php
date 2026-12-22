<?php

declare(strict_types=1);

namespace Brama;

/** A stateless pass for a single site and host. The caller decides whether a challenge is needed. */
final class ChallengeSession
{
    private const COOKIE_FORMAT = '/^([A-Za-z0-9_-]{1,1024})\.([a-f0-9]{64})$/D';
    private const TYPE_FORMAT = '/^[a-z]{1,32}$/D';
    private const ACTIVATION_FORMAT = '/^[A-Za-z0-9_-]{1,64}$/D';

    private function __construct(
        private readonly string $key,
        public readonly int $solveTime,
        private readonly int $idleTimeout,
        private readonly int $absoluteLifetime,
        private readonly int $validity,
        private readonly bool $bindUserAgent,
        private readonly bool $bindIp,
    ) {
    }

    public static function fromRules(Rules $rules): ?self
    {
        $section = $rules->section('challenge_session');
        if ($section === null) {
            return null;
        }

        return new self(
            hex2bin($section['key']),
            $section['solve_time'],
            $section['idle_timeout'],
            $section['absolute_lifetime'],
            $section['validity'],
            $section['bind_user_agent'],
            $section['bind_ip'],
        );
    }

    /** @return array{token: string, probe: ChallengeCookie, report_id: string}|null */
    public function startAttempt(
        Request $request,
        string $host,
        string $type,
        ?string $probe,
        int $now,
        ?string $captchaAnswer = null,
        ?string $activation = null,
        ?string $rule = null,
    ): ?array {
        $ip = $this->bindIp ? self::packedIp($request) : null;
        if ($this->bindIp && $ip === null) {
            return null;
        }

        if ($probe === null || preg_match('/^[a-f0-9]{32}$/D', $probe) !== 1) {
            $probe = bin2hex(random_bytes(16));
        }
        $expires = $now + $this->solveTime;
        $data = [
            'type' => $type,
            'report_id' => bin2hex(random_bytes(16)),
            'issued' => $now,
            'expires' => $expires,
            'probe' => $this->binding('probe', $probe),
            'ua' => $this->bindUserAgent ? $this->binding('user-agent', $request->userAgent ?? '') : null,
            'ip' => $ip === null ? null : $this->binding('ip', $ip),
        ];
        if ($activation !== null) {
            $data['activation'] = $activation;
        }
        if ($rule !== null) {
            $data['rule'] = $rule;
        }
        if ($captchaAnswer !== null) {
            $data['captcha'] = $this->binding('captcha-answer', $captchaAnswer);
        }
        $payload = self::encode($data);

        return [
            'token' => $payload . '.' . $this->attemptMac($host, $request, $payload),
            'probe' => new ChallengeCookie($probe, $expires),
            'report_id' => $data['report_id'],
        ];
    }

    public function readAttempt(Request $request, string $host, string $token, int $now): ?ChallengeAttempt
    {
        if (preg_match(self::COOKIE_FORMAT, $token, $match) !== 1
            || !hash_equals($this->attemptMac($host, $request, $match[1]), $match[2])) {
            return null;
        }

        $data = json_decode(base64_decode(strtr($match[1], '-_', '+/')), true, 8, JSON_THROW_ON_ERROR);
        $ip = $this->bindIp ? self::packedIp($request) : null;
        $expires = min($data['expires'], $data['issued'] + $this->solveTime);

        return new ChallengeAttempt(
            $data['type'],
            $data['probe'],
            $data['issued'] <= $now && $now < $expires
                && (!$this->bindUserAgent || $data['ua'] === $this->binding('user-agent', $request->userAgent ?? ''))
                && (!$this->bindIp || ($ip !== null && $data['ip'] === $this->binding('ip', $ip))),
            $data['captcha'] ?? null,
            $data['report_id'] ?? null,
            $now >= $expires,
            $data['activation'] ?? null,
            $data['rule'] ?? null,
        );
    }

    public function acceptsProbe(ChallengeAttempt $attempt, ?string $probe): bool
    {
        return $probe !== null && hash_equals($attempt->probeHash, $this->binding('probe', $probe));
    }

    public function acceptsCaptcha(ChallengeAttempt $attempt, ?string $answer): bool
    {
        if ($attempt->captchaHash === null || $answer === null || strlen($answer) > 32) {
            return false;
        }
        $answer = strtoupper(trim($answer));

        return strlen($answer) === CaptchaChallenge::LENGTH
            && hash_equals($attempt->captchaHash, $this->binding('captcha-answer', $answer));
    }

    private function attemptMac(string $host, Request $request, string $payload): string
    {
        return hash_hmac('sha256', "brama:challenge-attempt:v1\0" . strtolower($host) . "\0" . $request->requestUri . "\0" . $payload, $this->key);
    }

    public function issue(Request $request, string $host, string $type, int $now, ?string $activation = null): ?ChallengeCookie
    {
        $host = self::host($host);
        $ip = $this->bindIp ? self::packedIp($request) : null;
        if (preg_match(self::TYPE_FORMAT, $type) !== 1
            || ($activation !== null && preg_match(self::ACTIVATION_FORMAT, $activation) !== 1)
            || ($this->bindIp && $ip === null)) {
            return null;
        }

        $hardUntil = $now + min($this->absoluteLifetime, $this->validity);

        return $this->cookie([
            'host' => $host,
            'type' => $type,
            'activation' => $activation,
            'solved_at' => $now,
            'seen_at' => $now,
            'hard_until' => $hardUntil,
            'idle_until' => min($now + $this->idleTimeout, $hardUntil),
            'ua' => $this->bindUserAgent ? $this->binding('user-agent', $request->userAgent ?? '') : null,
            'ip' => $ip === null ? null : $this->binding('ip', $ip),
        ]);
    }

    public function resume(?string $value, Request $request, string $host, int $now): ?ChallengePass
    {
        if ($value === null || preg_match(self::COOKIE_FORMAT, $value, $match) !== 1
            || !hash_equals($this->mac($match[1]), $match[2])) {
            return null;
        }
        $data = json_decode(base64_decode(strtr($match[1], '-_', '+/')), true, 8);
        $ip = $this->bindIp ? self::packedIp($request) : null;
        if (!\is_array($data) || $data['host'] !== self::host($host) || $data['seen_at'] > $now
            || ($this->bindUserAgent && $data['ua'] !== $this->binding('user-agent', $request->userAgent ?? ''))
            || ($this->bindIp && ($ip === null || $data['ip'] !== $this->binding('ip', $ip)))) {
            return null;
        }

        // The currently synced policy can shorten a pass. Its original hard deadline remains
        // in the cookie even if the policy is later relaxed or a different agent renews it.
        $hardUntil = min($data['hard_until'], $data['solved_at'] + min($this->absoluteLifetime, $this->validity));
        $idleUntil = min($data['idle_until'], $data['seen_at'] + $this->idleTimeout);
        if ($now >= min($hardUntil, $idleUntil)) {
            return null;
        }

        $newUntil = min($now + $this->idleTimeout, $hardUntil);
        $renewal = null;
        if ($newUntil !== $data['idle_until'] || $hardUntil !== $data['hard_until']) {
            $data['idle_until'] = $newUntil;
            $data['seen_at'] = $now;
            $data['hard_until'] = $hardUntil;
            $renewal = $this->cookie($data);
        }

        return new ChallengePass($data['type'], $data['activation'], $renewal);
    }

    /** @param array<string, mixed> $data */
    private function cookie(array $data): ChallengeCookie
    {
        $payload = self::encode($data);

        return new ChallengeCookie($payload . '.' . $this->mac($payload), $data['idle_until']);
    }

    /** @param array<string, mixed> $data */
    private static function encode(array $data): string
    {
        return rtrim(strtr(base64_encode(json_encode($data, JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
    }

    private function mac(string $payload): string
    {
        return hash_hmac('sha256', "brama:challenge-pass:v1\0" . $payload, $this->key);
    }

    private function binding(string $kind, string $value): string
    {
        return hash_hmac('sha256', "brama:challenge-binding:{$kind}\0" . $value, $this->key);
    }

    private static function packedIp(Request $request): ?string
    {
        if ($request->ip === null) {
            return null;
        }
        $packed = @inet_pton($request->ip);

        return $packed === false ? null : $packed;
    }

    /** A malformed Host header gets a stand-in, so sending one never avoids a challenge. */
    private static function host(string $host): string
    {
        if (strlen($host) > 261 || preg_match('/^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::[0-9]{1,5})?$/iD', $host, $match) !== 1) {
            return 'invalid:' . hash('sha256', $host);
        }

        return strtolower($match[1]);
    }
}
