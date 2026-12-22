<?php

declare(strict_types=1);

namespace Brama;

final class Antibot
{
    public const WOULD_CHALLENGE = 'would_challenge';

    /** Lowest strength first. */
    public const TYPES = ['cookie', 'javascript', 'captcha'];

    public const RULE_KEY = '/^ANTIBOT_(URL|USER_AGENT|TYPE|RATE)_([1-9][0-9]{0,8})$/D';

    /**
     * @param list<string> $exempt
     * @param array<int, array{url: ?string, user_agent: ?string, type: string, threshold?: array{key: string, max: int, window: int}}> $rules
     * @param array<int, array<int, array<string, true>>> $crawlerRanges
     * @param ?array{type: string, id: string, until: int} $underAttack
     */
    private function __construct(
        private readonly array $exempt,
        private readonly array $rules,
        private readonly array $crawlerRanges,
        private readonly string $counterScope,
        private readonly ?array $underAttack,
    ) {
    }

    /** @param array<string, mixed> $section */
    public static function fromSection(array $section): self
    {
        $crawlers = $section['crawler_ip'] ?? null;

        return new self(
            $section['exempt'],
            $section['rules'],
            \is_array($crawlers) ? $crawlers : [],
            $section['counter_scope'] ?? '',
            $section['under_attack'] ?? null,
        );
    }

    /**
     * @param array<mixed> $settings
     * @return array{under_attack: ?array{type: string, id: string, until: int}, enabled: bool, exempt: list<string>, rules: array<int, array{url: ?string, user_agent: ?string, type: string, threshold?: array{key: string, max: int, window: int}}>}
     */
    public static function compile(array $settings): array
    {
        $enabled = self::value($settings, 'USE_ANTIBOT', 'no');
        if ($enabled !== 'yes' && $enabled !== 'no') {
            throw new \InvalidArgumentException('USE_ANTIBOT must be yes or no');
        }

        $exempt = [];
        foreach (EnvFile::split(self::value($settings, 'ANTIBOT_EXEMPT_URI', '')) as $pattern) {
            $exempt[] = self::compilePattern($pattern, 'ANTIBOT_EXEMPT_URI');
        }

        $fields = [];
        foreach ($settings as $key => $value) {
            if (preg_match(self::RULE_KEY, (string) $key, $match) === 1) {
                $fields[(int) $match[2]][$match[1]] = self::value($settings, $key, '');
            }
        }
        ksort($fields);

        $rules = [];
        foreach ($fields as $number => $rule) {
            $url = $rule['URL'] ?? '';
            $userAgent = $rule['USER_AGENT'] ?? '';
            $type = $rule['TYPE'] ?? '';
            $rate = $rule['RATE'] ?? '';
            if ($url === '' && $userAgent === '' && $type === '' && $rate === '') {
                continue;
            }
            if ($url === '' && $userAgent === '') {
                throw new \InvalidArgumentException("Antibot rule {$number} needs a URL or user agent pattern");
            }
            if (!\in_array($type, self::TYPES, true)) {
                throw new \InvalidArgumentException("ANTIBOT_TYPE_{$number} must select a challenge type");
            }
            $rules[$number] = [
                'url' => $url === '' ? null : self::compilePattern($url, "ANTIBOT_URL_{$number}"),
                'user_agent' => $userAgent === '' ? null : self::compilePattern($userAgent, "ANTIBOT_USER_AGENT_{$number}"),
                'type' => $type,
            ];
            if ($rate !== '') {
                if (preg_match('~^([0-9]{1,18})r/([smhd])$~D', $rate, $match) !== 1) {
                    throw new \InvalidArgumentException("ANTIBOT_RATE_{$number} must be a rate such as 100r/m");
                }

                $rules[$number]['threshold'] = [
                    'key' => hash('sha256', $url . "\0" . $userAgent . "\0" . (int) $match[1] . $match[2]),
                    'max' => (int) $match[1],
                    'window' => Limit::SECONDS[$match[2]],
                ];
            }
        }

        $underAttack = self::value($settings, 'ANTIBOT_UNDER_ATTACK', '');
        $activation = null;
        if ($underAttack !== '') {
            if (preg_match('/^([a-z]+):([a-f0-9]{32}):(0|[1-9][0-9]{0,17})$/D', $underAttack, $match) !== 1
                || !\in_array($match[1], self::TYPES, true)) {
                throw new \InvalidArgumentException('ANTIBOT_UNDER_ATTACK must contain a challenge type, activation ID and deadline');
            }
            $activation = ['type' => $match[1], 'id' => $match[2], 'until' => (int) $match[3]];
        }

        return ['enabled' => $enabled === 'yes', 'exempt' => $exempt, 'rules' => $rules, 'under_attack' => $activation];
    }

    /** @return ?array{rule: string, type: string, activation?: string} */
    public function match(
        Request $request,
        CounterStore $store,
        ErrorCounter $errors,
        int $now,
        ?string $answerType = null,
        ?ChallengeReport $report = null,
        ?string $answerRule = null,
        bool $retry = false,
    ): ?array {
        $activation = $this->underAttack;
        if ($activation !== null && $activation['until'] !== 0 && $now >= $activation['until']) {
            $activation = null;
        }
        if (($this->rules === [] && $activation === null) || ($answerType === null && !$request->canBeChallenged())) {
            return null;
        }

        if ($request->ip !== null && $this->crawlerRanges !== []) {
            try {
                if (IpNetworks::fromCompiled($this->crawlerRanges)->contains($request->ip)) {
                    return null;
                }
            } catch (\Throwable) {
                $errors->increment('rules_invalid');
                $report?->error();
            }
        }

        // As in the whitelist, a target with dot segments never matches an exemption by URI.
        foreach ($request->hasDotSegment() ? [] : $this->exempt as $pattern) {
            $matched = self::matches($pattern, (string) $request->uri, $errors);
            if ($matched === null) {
                $report?->error();
            }
            if ($matched !== false) {
                return null;
            }
        }

        $winner = $activation !== null && ($answerType === null || $answerType === $activation['type'])
            && ($answerRule === null || $answerRule === 'under_attack')
            ? ['rule' => 'under_attack', 'type' => $activation['type']]
            : null;
        $best = $winner === null ? -1 : array_search($winner['type'], self::TYPES, true);
        $counts = [];
        foreach ($this->rules as $number => $rule) {
            if (($answerType !== null && $rule['type'] !== $answerType) || ($answerRule !== null && $answerRule !== (string) $number)) {
                continue;
            }
            $strength = array_search($rule['type'], self::TYPES, true);
            $threshold = $rule['threshold'] ?? null;
            if ($strength === false || ($strength <= $best && $threshold === null)) {
                continue;
            }
            $urlMatch = self::matches($rule['url'], (string) $request->uri, $errors);
            $agentMatch = self::matches($rule['user_agent'], $request->userAgent ?? '', $errors);
            if ($urlMatch === null || $agentMatch === null) {
                $report?->ruleError($rule['type'], (string) $number);
                continue;
            }
            if (!$urlMatch || !$agentMatch) {
                continue;
            }

            // The signed attempt was issued after its rule crossed the threshold.
            if ($threshold !== null && ($answerType === null || $retry)) {
                $key = "antibot:{$this->counterScope}:{$threshold['key']}";
                if (!array_key_exists($key, $counts)) {
                    try {
                        $counts[$key] = $store->hit(
                            $key,
                            $threshold['window'],
                            $retry ? CounterStore::READ_WINDOW : $threshold['max'],
                            $now,
                            keepLatest: !$retry,
                        );
                    } catch (StoreException) {
                        $counts[$key] = null;
                        $errors->increment('store_failed');
                        $report?->ruleError($rule['type'], (string) $number);
                    }
                }
                if ($counts[$key] === null || $counts[$key] <= $threshold['max']) {
                    continue;
                }
            }

            if ($strength > $best) {
                $best = $strength;
                $winner = ['rule' => (string) $number, 'type' => $rule['type']];
            }
        }

        if ($winner !== null && $activation !== null) {
            $winner['activation'] = $activation['id'];
        }

        return $winner;
    }

    private static function matches(?string $pattern, string $subject, ErrorCounter $errors): ?bool
    {
        if ($pattern === null) {
            return true;
        }
        $result = @preg_match($pattern, $subject);
        if ($result === false) {
            $errors->increment('regex_failed');

            return null;
        }

        return $result === 1;
    }

    private static function compilePattern(string $pattern, string $key): string
    {
        $compiled = Patterns::compile([$pattern]);
        if ($compiled['invalid'] !== [] || preg_match('/[\x00-\x1f\x7f]/', $pattern) === 1) {
            throw new \InvalidArgumentException("{$key} contains an invalid pattern");
        }

        return $compiled['compiled'][0];
    }

    /** @param array<mixed> $settings */
    private static function value(array $settings, string $key, string $default): string
    {
        $value = \array_key_exists($key, $settings) ? $settings[$key] : $default;
        if (!\is_string($value) || preg_match('//u', $value) !== 1) {
            throw new \InvalidArgumentException("{$key} must be UTF-8 text");
        }

        return $value;
    }
}
