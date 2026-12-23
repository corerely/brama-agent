<?php

declare(strict_types=1);

namespace Brama;

final class Antibot
{
    public const WOULD_CHALLENGE = 'would_challenge';

    /** Lowest strength first. */
    public const TYPES = ['cookie', 'javascript', 'captcha'];

    /** The rules of Automatic (ADR 0011), as events name them. */
    public const AUTOMATIC_PAGES = 'automatic_pages';
    public const AUTOMATIC_ERRORS = 'automatic_errors';
    public const AUTOMATIC_TOOL = 'automatic_tool';

    public const REFUSED_POST = 'antibot_post';

    /** Bad responses within a minute that make a client suspicious. Bad behaviour bans at 10 by default. */
    private const ERRORS = 5;
    private const ERRORS_WINDOW = 60;

    /** A rate, whose count fits an integer. */
    public const RATE = '~^([0-9]{1,18})r/([smhd])$~D';

    public const RULE_KEY = '/^ANTIBOT_(URL|USER_AGENT|TYPE|RATE)_([1-9][0-9]{0,8})$/D';

    /**
     * @param list<string> $exempt
     * @param array<int, array{url: ?string, user_agent: ?string, type: string, threshold?: array{key: string, max: int, window: int}}> $rules
     * @param array<int, array<int, array<string, true>>> $crawlerRanges
     * @param ?array{type: string, id: string, until: int} $underAttack
     * @param array<int, array<int, array<string, true>>> $exemptIp
     * @param ?array{max: int, window: int, status_codes: list<int>, forms: list<string>, tools: ?string} $automatic
     */
    private function __construct(
        private readonly array $exempt,
        private readonly array $rules,
        private readonly array $crawlerRanges,
        private readonly string $counterScope,
        private readonly ?array $underAttack,
        private readonly array $exemptIp,
        private readonly ?array $automatic,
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
            $section['exempt_ip'] ?? [],
            $section['automatic'] ?? null,
        );
    }

    /**
     * @param array<string, string> $settings as Sync\PolicySettings read them, so every value here is one the engine can use
     * @return array{under_attack: ?array{type: string, id: string, until: int}, enabled: bool, exempt: list<string>, exempt_ip: array<int, array<int, array<string, true>>>, automatic: ?array{max: int, window: int, status_codes: list<int>, forms: list<string>, tools: ?string}, rules: array<int, array{url: ?string, user_agent: ?string, type: string, threshold?: array{key: string, max: int, window: int}}>}
     */
    public static function compile(array $settings): array
    {
        $fields = [];
        foreach ($settings as $key => $value) {
            if (preg_match(self::RULE_KEY, (string) $key, $match) === 1) {
                $fields[(int) $match[2]][$match[1]] = $value;
            }
        }
        ksort($fields);

        $rules = [];
        foreach ($fields as $number => $rule) {
            $url = $rule['URL'] ?? '';
            $userAgent = $rule['USER_AGENT'] ?? '';
            $type = $rule['TYPE'] ?? '';
            $rate = $rule['RATE'] ?? '';
            if (($url === '' && $userAgent === '') || $type === '') {
                continue;
            }
            $rules[$number] = [
                'url' => $url === '' ? null : self::compilePattern($url),
                'user_agent' => $userAgent === '' ? null : self::compilePattern($userAgent),
                'type' => $type,
            ];
            if ($rate !== '') {
                [$max, $window] = self::rate($rate);
                $rules[$number]['threshold'] = [
                    'key' => hash('sha256', $url . "\0" . $userAgent . "\0" . $max . substr($rate, -1)),
                    'max' => $max,
                    'window' => $window,
                ];
            }
        }

        return [
            'enabled' => ($settings['USE_ANTIBOT'] ?? 'no') === 'yes',
            'exempt' => array_map(self::compilePattern(...), EnvFile::split($settings['ANTIBOT_EXEMPT_URI'] ?? '')),
            'exempt_ip' => IpNetworks::compile(EnvFile::split($settings['ANTIBOT_EXEMPT_IP'] ?? ''))['compiled'],
            'rules' => $rules,
            'under_attack' => self::activation($settings['ANTIBOT_UNDER_ATTACK'] ?? ''),
            'automatic' => self::compileAutomatic($settings),
        ];
    }

    /**
     * @param array<string, string> $settings
     * @return ?array{max: int, window: int, status_codes: list<int>, forms: list<string>, tools: ?string}
     */
    private static function compileAutomatic(array $settings): ?array
    {
        if (($settings['ANTIBOT_AUTOMATIC'] ?? 'no') === 'no') {
            return null;
        }
        [$max, $window] = self::rate($settings['ANTIBOT_AUTOMATIC_RATE'] ?? '60r/m');
        $tools = $settings['ANTIBOT_AUTOMATIC_TOOLS'] ?? '';

        return [
            'max' => $max,
            'window' => $window,
            'status_codes' => BadBehavior::statusCodes($settings['BAD_BEHAVIOR_STATUS_CODES'] ?? ''),
            'forms' => array_map(self::compilePattern(...), EnvFile::split($settings['ANTIBOT_AUTOMATIC_FORM_URI'] ?? '')),
            'tools' => $tools === '' ? null : self::compilePattern($tools),
        ];
    }

    /** @return ?array{type: string, id: string, until: int} Under Attack's challenge type, activation ID and deadline, or null if $value is not one */
    public static function activation(string $value): ?array
    {
        return preg_match('/^([a-z]+):([a-f0-9]{32}):(0|[1-9][0-9]{0,17})$/D', $value, $match) === 1 && \in_array($match[1], self::TYPES, true)
            ? ['type' => $match[1], 'id' => $match[2], 'until' => (int) $match[3]]
            : null;
    }

    public static function isPattern(string $pattern): bool
    {
        return Patterns::compile([$pattern])['invalid'] === [] && preg_match('/[\x00-\x1f\x7f]/', $pattern) !== 1;
    }

    /** @return array{int, int} the count and its window in seconds */
    private static function rate(string $rate): array
    {
        preg_match(self::RATE, $rate, $match);

        return [(int) $match[1], Limit::SECONDS[$match[2]]];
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
        ?ChallengePass $pass = null,
        ?CounterStore $clients = null,
    ): ?array {
        $activation = $this->underAttack;
        if ($activation !== null && $activation['until'] !== 0 && $now >= $activation['until']) {
            $activation = null;
        }
        if (($this->rules === [] && $activation === null && $this->automatic === null) || ($answerType === null && !$request->canBeChallenged())) {
            return null;
        }

        if ($this->isExempt($request, $errors, $report)) {
            return null;
        }

        $winner = $activation !== null && ($answerType === null || $answerType === $activation['type'])
            && ($answerRule === null || $answerRule === 'under_attack')
            ? ['rule' => 'under_attack', 'type' => $activation['type']]
            : null;
        $best = $winner === null ? -1 : array_search($winner['type'], self::TYPES, true);
        $suspect = match (true) {
            $clients === null || $this->automatic === null => null,
            // The signed attempt was issued while the client was suspicious.
            $answerType !== null && !$retry => str_starts_with((string) $answerRule, 'automatic_') ? ['rule' => $answerRule, 'type' => $answerType] : null,
            default => $this->suspect($request, $clients, $errors, $now, $pass, record: !$retry),
        };
        if ($suspect !== null && ($answerType === null || ($suspect['type'] === $answerType && $suspect['rule'] === $answerRule))
            && array_search($suspect['type'], self::TYPES, true) > $best) {
            $winner = $suspect;
            $best = array_search($suspect['type'], self::TYPES, true);
        }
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

    /**
     * The challenge that Automatic asks of this client, or null. A client over the page limit
     * gets a JavaScript challenge; its requests with a JavaScript pass are counted on their own,
     * and over the same limit they need a CAPTCHA.
     *
     * @return ?array{rule: string, type: string}
     */
    private function suspect(Request $request, CounterStore $store, ErrorCounter $errors, int $now, ?ChallengePass $pass, bool $record = true): ?array
    {
        if ($this->automatic === null || $this->isForm($request, $errors)) {
            return null;
        }
        if ($this->automatic['tools'] !== null && self::matches($this->automatic['tools'], $request->userAgent ?? '', $errors) === true) {
            return ['rule' => self::AUTOMATIC_TOOL, 'type' => 'captcha'];
        }
        $network = $request->clientNetwork();
        if ($network === null || $pass?->type === 'captcha') {
            return null;
        }

        $proven = $pass?->type === 'javascript';
        try {
            $max = $this->automatic['max'];
            $pages = $store->hit(
                $this->clientKey($proven ? 'proven' : 'pages', $network),
                $this->automatic['window'],
                $record ? $max : CounterStore::READ_WINDOW,
                $now,
                keepLatest: $record,
            );
            if ($pages > $max) {
                return ['rule' => self::AUTOMATIC_PAGES, 'type' => $proven ? 'captcha' : 'javascript'];
            }
            if (!$proven && $store->hit($this->clientKey('errors', $network), self::ERRORS_WINDOW, CounterStore::READ_WINDOW, $now) >= self::ERRORS) {
                return ['rule' => self::AUTOMATIC_ERRORS, 'type' => 'javascript'];
            }
        } catch (StoreException) {
            $errors->increment('store_failed');
        }

        return null;
    }

    /**
     * Why a POST is refused, or null. A challenge would lose the form, so a suspicious client
     * without the pass it needs may post only to the shop's forms and exempt URLs. A site
     * without a list of forms refuses none.
     *
     * @return ?array{rule: string, type: string}
     */
    public function refusal(Request $request, CounterStore $store, ErrorCounter $errors, int $now, ?ChallengePass $pass): ?array
    {
        if ($this->automatic === null || $request->uri === null || $this->isExempt($request, $errors)) {
            return null;
        }
        $suspect = $this->suspect($request, $store, $errors, $now, $pass);

        return $this->automatic['forms'] === [] || $suspect === null || self::satisfies($pass, $suspect['type']) ? null : $suspect;
    }

    /** Whether Automatic counts the request as a page load, whatever passes the client has. */
    public function isPageLoad(Request $request, ErrorCounter $errors): bool
    {
        return $this->automatic !== null && $request->uri !== null && !$this->isForm($request, $errors) && !$this->isExempt($request, $errors);
    }

    /** Counts the application's bad responses to a client. */
    public function countResponse(Request $request, int $status, CounterStore $store, ErrorCounter $errors, int $now): void
    {
        $network = $request->clientNetwork();
        if ($this->automatic === null || $network === null || !\in_array($status, $this->automatic['status_codes'], true)
            || !$this->isPageLoad($request, $errors)) {
            return;
        }
        try {
            $store->hit($this->clientKey('errors', $network), self::ERRORS_WINDOW, self::ERRORS, $now, keepLatest: true);
        } catch (StoreException) {
            $errors->increment('store_failed');
        }
    }

    public static function satisfies(?ChallengePass $pass, string $type): bool
    {
        $strength = $pass === null ? false : array_search($pass->type, self::TYPES, true);

        return $strength !== false && $strength >= array_search($type, self::TYPES, true);
    }

    /** Whether antibot leaves the request alone. An exemption that cannot be checked counts as one. */
    private function isExempt(Request $request, ErrorCounter $errors, ?ChallengeReport $report = null): bool
    {
        if ($request->ip !== null && ($this->crawlerRanges !== [] || $this->exemptIp !== [])) {
            try {
                if (IpNetworks::fromCompiled($this->crawlerRanges)->contains($request->ip)
                    || IpNetworks::fromCompiled($this->exemptIp)->contains($request->ip)) {
                    return true;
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
                return true;
            }
        }

        return false;
    }

    private function isForm(Request $request, ErrorCounter $errors): bool
    {
        foreach ($request->hasDotSegment() ? [] : $this->automatic['forms'] ?? [] as $pattern) {
            if (self::matches($pattern, (string) $request->uri, $errors) !== false) {
                return true;
            }
        }

        return false;
    }

    private function clientKey(string $counter, string $network): string
    {
        return "antibot:{$this->counterScope}:{$counter}:" . bin2hex($network);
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

    private static function compilePattern(string $pattern): string
    {
        return Patterns::compile([$pattern])['compiled'][0];
    }
}
