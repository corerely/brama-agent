<?php

declare(strict_types=1);

namespace Brama\Sync;

use Brama\Antibot;
use Brama\BadBehavior;
use Brama\Blacklist;
use Brama\Duration;
use Brama\EnvFile;
use Brama\IpNetworks;
use Brama\Limit;
use Brama\Override;
use Brama\Whitelist;

final class Mapping
{
    private const SECURITY_MODES = ['block', 'detect'];
    private const SWITCHES = ['USE_WHITELIST', 'USE_BLACKLIST', 'USE_LIMIT_REQ', 'USE_BAD_BEHAVIOR'];

    private const WHITELIST_KINDS = ['IP' => 'ip', 'USER_AGENT' => 'user_agent', 'URI' => 'uri'];

    private const BLACKLIST_KINDS = [
        'IP' => 'ip',
        'USER_AGENT' => 'user_agent',
        'URI' => 'uri',
        'IGNORE_IP' => 'ignore_ip',
        'IGNORE_USER_AGENT' => 'ignore_user_agent',
        'IGNORE_URI' => 'ignore_uri',
    ];

    /** The kinds of the bundle's lists, which Brama Cloud makes from the community lists. */
    private const BUNDLE_LIST_KINDS = ['IP', 'USER_AGENT', 'URI'];

    private const LIMIT_URL = '/^LIMIT_REQ_URL(?:_([0-9]+))?$/D';

    /** BunkerWeb's checks of these settings; a value that fails one is never stored there. */
    private const STATUS_CODES = '/^( *[1-5]\d{2} *)+$/D';
    /** Not BunkerWeb's "^[1-9][0-9]*", which has no end and lets "10abc" through to tonumber(). */
    private const THRESHOLD = '/^[1-9]\d{0,17}$/D';

    private const IGNORED = [
        'WHITELIST_RDNS' => ['USE_WHITELIST', ''],
        'WHITELIST_RDNS_URLS' => ['USE_WHITELIST', ''],
        'WHITELIST_ASN' => ['USE_WHITELIST', ''],
        'WHITELIST_ASN_URLS' => ['USE_WHITELIST', ''],
        'BLACKLIST_RDNS' => ['USE_BLACKLIST', ''],
        'BLACKLIST_RDNS_URLS' => ['USE_BLACKLIST', ''],
        'BLACKLIST_ASN' => ['USE_BLACKLIST', ''],
        'BLACKLIST_ASN_URLS' => ['USE_BLACKLIST', ''],
        'BLACKLIST_IGNORE_RDNS' => ['USE_BLACKLIST', ''],
        'BLACKLIST_IGNORE_RDNS_URLS' => ['USE_BLACKLIST', ''],
        'BLACKLIST_IGNORE_ASN' => ['USE_BLACKLIST', ''],
        'BLACKLIST_IGNORE_ASN_URLS' => ['USE_BLACKLIST', ''],
        'WHITELIST_COUNTRY' => [null, ''],
        'BLACKLIST_COUNTRY' => [null, ''],
        'USE_LIMIT_REQ_GLOBAL' => [null, 'no'],
        'USE_LIMIT_CONN' => [null, 'no'],
        'BAD_BEHAVIOR_BAN_SCOPE' => ['USE_BAD_BEHAVIOR', 'service'],
    ];

    private const IGNORED_HEADER_RULES = [
        'WHITELIST_HEADER_NAME' => 'USE_WHITELIST',
        'BLACKLIST_HEADER_NAME' => 'USE_BLACKLIST',
        'BLACKLIST_IGNORE_HEADER_NAME' => 'USE_BLACKLIST',
    ];

    /**
     * @param array<string, string> $settings
     * @param list<array{name: string, url: string, rate: string}> $limitRules
     * @param array<string, mixed>|null $badBehavior
     * @param list<string> $ignored
     */
    private function __construct(
        private readonly array $settings,
        private readonly array $limitRules,
        private readonly ?array $badBehavior,
        private readonly array $ignored,
        private readonly array $antibot,
        private readonly ?array $challengeBan,
    ) {
    }

    /** @throws SyncFailed */
    public static function fromConfig(mixed $config): self
    {
        if (!\is_array($config)) {
            throw new SyncFailed('The bundle has no settings');
        }
        $settings = [];
        foreach (self::keys() as $key) {
            $settings[$key] = self::value($config, $key);
        }
        if (!\in_array($settings['SECURITY_MODE'], self::SECURITY_MODES, true)) {
            throw new SyncFailed("SECURITY_MODE must be block or detect, not {$settings['SECURITY_MODE']}");
        }
        foreach ([...self::SWITCHES, 'EVENT_LOG_ANONYMIZE_IP'] as $switch) {
            if (!\in_array($settings[$switch], ['yes', 'no'], true)) {
                throw new SyncFailed("{$switch} must be yes or no, not {$settings[$switch]}");
            }
        }
        $on = static fn (?string $switch): bool => $switch === null || $settings[$switch] === 'yes';

        $limitRules = $on('USE_LIMIT_REQ') ? self::limitRules($config) : [];
        $badBehavior = $on('USE_BAD_BEHAVIOR') ? self::badBehavior($config) : null;

        $ignored = [];
        foreach (self::IGNORED as $key => [$switch, $off]) {
            if ($on($switch) && \is_string($config[$key] ?? null) && trim($config[$key]) !== $off) {
                $ignored[] = $key;
            }
        }
        foreach (self::IGNORED_HEADER_RULES as $prefix => $switch) {
            foreach ($config as $key => $value) {
                if ($on($switch) && preg_match('/^' . $prefix . '(?:_[0-9]+)?$/D', (string) $key) === 1 && \is_string($value) && trim($value) !== '') {
                    $ignored[] = (string) $key;
                }
            }
        }

        sort($ignored);

        try {
            $antibot = Antibot::compile($config);
        } catch (\InvalidArgumentException $e) {
            throw new SyncFailed($e->getMessage());
        }

        return new self($settings, $limitRules, $badBehavior, $ignored, $antibot, self::challengeBan($config));
    }

    /** @return list<string> */
    public function ignored(): array
    {
        return $this->ignored;
    }

    /**
     * Community lists add to the blacklist's inline entries. The signed crawler ranges are
     * compiled separately for antibot.
     *
     * @param array<string, list<string>> $lists entries by kind (IP, USER_AGENT, URI, CRAWLER_IP)
     * @return array{sections: array<string, mixed>, invalid: array<string, array<string, list<string>>>}
     */
    public function compile(array $lists): array
    {
        $sections = ['security_mode' => $this->settings['SECURITY_MODE']];
        $invalid = [];
        $crawlerRanges = $lists['CRAWLER_IP'] ?? [];
        foreach ($crawlerRanges as $range) {
            if (preg_match('~/[1-9][0-9]{0,2}$~D', $range) !== 1) {
                throw new SyncFailed('The bundle contains an invalid crawler range');
            }
        }
        $crawlers = IpNetworks::compile($crawlerRanges);
        if ($crawlers['invalid'] !== []) {
            throw new SyncFailed('The bundle contains an invalid crawler range');
        }

        try {
            $sections['override'] = Override::compile(array_intersect_key($this->settings, array_flip(Override::KEYS)));
        } catch (\InvalidArgumentException $e) {
            throw new SyncFailed($e->getMessage());
        }
        $sections['event_log'] = ['anonymize_ip' => $this->settings['EVENT_LOG_ANONYMIZE_IP'] === 'yes'];

        $merged = fn (string $plugin, string $kind): array => array_merge(
            $plugin === 'blacklist' && \in_array($kind, self::BUNDLE_LIST_KINDS, true) ? $lists[$kind] ?? [] : [],
            EnvFile::split($this->settings[strtoupper($plugin) . "_{$kind}"]),
        );

        if ($this->settings['USE_WHITELIST'] === 'yes') {
            $whitelist = Whitelist::compile($merged('whitelist', 'IP'), $merged('whitelist', 'USER_AGENT'), $merged('whitelist', 'URI'));
            $sections['whitelist'] = $whitelist['section'];
            $invalid['whitelist'] = array_filter($whitelist['invalid']);
        }

        if ($this->settings['USE_BLACKLIST'] === 'yes') {
            $blocklists = [];
            foreach (self::BLACKLIST_KINDS as $kind => $key) {
                $blocklists[$key] = $merged('blacklist', $kind);
            }
            $blacklist = Blacklist::compile($blocklists);
            $sections['blacklist'] = $blacklist['section'];
            $invalid['blacklist'] = array_filter($blacklist['invalid']);
        }

        if ($this->settings['USE_LIMIT_REQ'] === 'yes') {
            $rules = [];
            $duplicate = [];
            foreach ($this->limitRules as $rule) {
                if (isset($rules[$rule['url']])) {
                    $duplicate[] = "{$rule['name']}={$rule['url']}";
                } else {
                    $rules[$rule['url']] = $rule;
                }
            }
            $limit = Limit::compile(array_values($rules));
            $sections['limit'] = $limit['section'];
            $invalid['limit'] = array_filter([
                'url' => array_map(static fn (array $rule): string => "{$rule['name']}={$rule['url']}", $limit['invalid']),
                'duplicate' => $duplicate,
            ]);
        }

        if ($this->badBehavior !== null) {
            $sections['badbehavior'] = $this->badBehavior;
        }

        $underAttack = $this->antibot['under_attack'];
        if ($this->antibot['enabled'] || $underAttack !== null) {
            $sections['antibot'] = [
                'exempt' => $this->antibot['exempt'],
                'rules' => $this->antibot['enabled'] ? $this->antibot['rules'] : [],
            ];
            if ($underAttack !== null) {
                $sections['antibot']['under_attack'] = $underAttack;
            }
            if ($crawlerRanges !== []) {
                $sections['antibot']['crawler_ip'] = $crawlers['compiled'];
            }
        }

        if ($this->challengeBan !== null) {
            $sections['challenge_ban'] = $this->challengeBan;
        }

        return ['sections' => $sections, 'invalid' => array_filter($invalid)];
    }

    /**
     * @param array<mixed> $config
     * @return list<array{name: string, url: string, rate: string}>
     */
    private static function limitRules(array $config): array
    {
        $rules = [];
        foreach (array_keys($config) as $key) {
            if (preg_match(self::LIMIT_URL, (string) $key, $match) !== 1) {
                continue;
            }
            $suffix = isset($match[1]) ? "_{$match[1]}" : '';
            // Brama Cloud fills in the other half of a numbered pair with its default, so a half
            // that is missing means the format has changed.
            $rate = self::value($config, "LIMIT_REQ_RATE{$suffix}");
            if (preg_match(Limit::RATE, $rate) !== 1) {
                throw new SyncFailed("LIMIT_REQ_RATE{$suffix} must be a rate such as 10r/m, not {$rate}");
            }
            $rules[] = ['name' => (string) $key, 'url' => self::value($config, (string) $key), 'rate' => $rate, 'n' => isset($match[1]) ? (int) $match[1] : -1];
        }
        if (!array_filter($rules, static fn (array $rule): bool => $rule['n'] === -1)) {
            throw new SyncFailed("The bundle's settings have no LIMIT_REQ_URL");
        }
        usort($rules, static fn (array $a, array $b): int => $a['n'] <=> $b['n']);

        return array_map(static fn (array $rule): array => ['name' => $rule['name'], 'url' => $rule['url'], 'rate' => $rule['rate']], $rules);
    }

    /**
     * @param array<mixed> $config
     * @return array<string, mixed>
     */
    private static function badBehavior(array $config): array
    {
        $codes = self::value($config, 'BAD_BEHAVIOR_STATUS_CODES');
        if (preg_match(self::STATUS_CODES, $codes) !== 1) {
            throw new SyncFailed("BAD_BEHAVIOR_STATUS_CODES must be status codes such as 404 429, not {$codes}");
        }
        $threshold = self::value($config, 'BAD_BEHAVIOR_THRESHOLD');
        if (preg_match(self::THRESHOLD, $threshold) !== 1) {
            throw new SyncFailed("BAD_BEHAVIOR_THRESHOLD must be a whole number above 0, not {$threshold}");
        }
        // BunkerWeb reads a ban time it cannot parse as 0, a permanent ban.
        $times = [];
        foreach (['BAD_BEHAVIOR_COUNT_TIME', 'BAD_BEHAVIOR_BAN_TIME'] as $key) {
            $times[$key] = Duration::parse(self::value($config, $key), 's')
                ?? throw new SyncFailed("{$key} must be a duration such as 60 or 1d, not {$config[$key]}");
        }

        return BadBehavior::compile($codes, (int) $threshold, $times['BAD_BEHAVIOR_COUNT_TIME'], $times['BAD_BEHAVIOR_BAN_TIME']);
    }

    /**
     * @param array<mixed> $config
     * @return array{threshold: int, count_time: int, ban_time: int}|null
     */
    private static function challengeBan(array $config): ?array
    {
        // Bundles signed before this feature do not carry these settings.
        $config += [
            'USE_ANTIBOT_BAN' => 'no',
            'ANTIBOT_BAN_THRESHOLD' => '5',
            'ANTIBOT_BAN_COUNT_TIME' => '10m',
        ];
        $enabled = self::value($config, 'USE_ANTIBOT_BAN');
        if (!\in_array($enabled, ['yes', 'no'], true)) {
            throw new SyncFailed('USE_ANTIBOT_BAN must be yes or no');
        }

        $threshold = self::value($config, 'ANTIBOT_BAN_THRESHOLD');
        if (preg_match(self::THRESHOLD, $threshold) !== 1) {
            throw new SyncFailed('ANTIBOT_BAN_THRESHOLD must be a whole number above 0');
        }
        $window = Duration::parse(self::value($config, 'ANTIBOT_BAN_COUNT_TIME'), 's');
        if ($window === null || $window < 1) {
            throw new SyncFailed('ANTIBOT_BAN_COUNT_TIME must be a positive duration such as 10m');
        }
        if ($enabled === 'no') {
            return null;
        }

        $duration = Duration::parse(self::value($config, 'BAD_BEHAVIOR_BAN_TIME'), 's')
            ?? throw new SyncFailed('BAD_BEHAVIOR_BAN_TIME must be a duration such as 60 or 1d');

        return ['threshold' => (int) $threshold, 'count_time' => $window, 'ban_time' => $duration];
    }

    /** @param array<mixed> $config */
    private static function value(array $config, string $key): string
    {
        if (!\is_string($config[$key] ?? null)) {
            throw new SyncFailed("The bundle's settings have no {$key}");
        }

        return $config[$key];
    }

    /** @return list<string> */
    private static function keys(): array
    {
        $keys = ['SECURITY_MODE', ...self::SWITCHES, 'BLACKLIST_COMMUNITY_LISTS', ...Override::KEYS, 'EVENT_LOG_ANONYMIZE_IP'];
        foreach (array_keys(self::WHITELIST_KINDS) as $kind) {
            array_push($keys, "WHITELIST_{$kind}", "WHITELIST_{$kind}_URLS");
        }
        foreach (array_keys(self::BLACKLIST_KINDS) as $kind) {
            array_push($keys, "BLACKLIST_{$kind}", "BLACKLIST_{$kind}_URLS");
        }

        return $keys;
    }
}
