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
use Brama\SecurityMode;
use Brama\Whitelist;

final class Mapping
{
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

    /** Settings of the ported plugins that the engine knows but does not apply: the switch each belongs to, and its value without effect. */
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
     * @param array<string, string> $settings the ones the engine can use
     * @param list<string> $ignored
     */
    private function __construct(
        private readonly array $settings,
        private readonly bool $anonymizeIp,
        private readonly array $ignored,
    ) {
    }

    /** @param array<mixed> $sent the bundle's settings */
    public static function fromConfig(array $sent): self
    {
        $read = PolicySettings::read($sent);
        $on = static fn (?string $switch): bool => $switch === null || ($read->usable[$switch] ?? 'yes') === 'yes';

        $ignored = $read->ignored;
        foreach (self::IGNORED as $key => [$switch, $off]) {
            if ($on($switch) && \is_string($sent[$key] ?? null) && trim($sent[$key]) !== $off) {
                $ignored[] = $key;
            }
        }
        foreach (self::IGNORED_HEADER_RULES as $prefix => $switch) {
            foreach ($sent as $key => $value) {
                if ($on($switch) && preg_match('/^' . $prefix . '(?:_[0-9]+)?$/D', (string) $key) === 1 && \is_string($value) && trim($value) !== '') {
                    $ignored[] = (string) $key;
                }
            }
        }
        sort($ignored);

        // A value it does not know still asks for some way to anonymise.
        return new self($read->usable, ($sent['EVENT_LOG_ANONYMIZE_IP'] ?? 'no') !== 'no', $ignored);
    }

    /** @return array<string, string> the bundle's settings the engine can use */
    public function settings(): array
    {
        return $this->settings;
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
     * @param SecurityMode $mode the agent's mode, for a policy whose mode the engine does not know
     * @return array{sections: array<string, mixed>, invalid: array<string, array<string, list<string>>>}
     */
    public function compile(array $lists, SecurityMode $mode = SecurityMode::Detect): array
    {
        $sections = ['security_mode' => $this->settings['SECURITY_MODE'] ?? $mode->value];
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

        $override = Override::compile($this->settings);
        $sections['override'] = $override['section'];
        $invalid += $override['invalid'];
        $sections['event_log'] = ['anonymize_ip' => $this->anonymizeIp];

        $merged = fn (string $plugin, string $kind): array => array_merge(
            $plugin === 'blacklist' && \in_array($kind, self::BUNDLE_LIST_KINDS, true) ? $lists[$kind] ?? [] : [],
            EnvFile::split($this->settings[strtoupper($plugin) . "_{$kind}"] ?? ''),
        );

        if ($this->on('USE_WHITELIST')) {
            $whitelist = Whitelist::compile($merged('whitelist', 'IP'), $merged('whitelist', 'USER_AGENT'), $merged('whitelist', 'URI'));
            $sections['whitelist'] = $whitelist['section'];
            $invalid['whitelist'] = array_filter($whitelist['invalid']);
        }

        if ($this->on('USE_BLACKLIST')) {
            $blocklists = [];
            foreach (self::BLACKLIST_KINDS as $kind => $key) {
                $blocklists[$key] = $merged('blacklist', $kind);
            }
            $blacklist = Blacklist::compile($blocklists);
            $sections['blacklist'] = $blacklist['section'];
            $invalid['blacklist'] = array_filter($blacklist['invalid']);
        }

        if ($this->on('USE_LIMIT_REQ')) {
            $rules = [];
            $duplicate = [];
            foreach ($this->limitRules() as $rule) {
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

        $badBehavior = $this->on('USE_BAD_BEHAVIOR') ? $this->badBehavior() : null;
        if ($badBehavior !== null) {
            $sections['badbehavior'] = $badBehavior;
        }

        $antibot = Antibot::compile($this->settings);
        $underAttack = $antibot['under_attack'];
        if ($antibot['enabled'] || $underAttack !== null) {
            $sections['antibot'] = [
                'exempt' => $antibot['exempt'],
                'rules' => $antibot['enabled'] ? $antibot['rules'] : [],
            ];
            if ($antibot['exempt_ip'] !== []) {
                $sections['antibot']['exempt_ip'] = $antibot['exempt_ip'];
            }
            if ($antibot['enabled'] && $antibot['automatic'] !== null) {
                $sections['antibot']['automatic'] = $antibot['automatic'];
            }
            if ($underAttack !== null) {
                $sections['antibot']['under_attack'] = $underAttack;
            }
            if ($crawlerRanges !== []) {
                $sections['antibot']['crawler_ip'] = $crawlers['compiled'];
            }
        }

        $challengeBan = $this->challengeBan();
        if ($challengeBan !== null) {
            $sections['challenge_ban'] = $challengeBan;
        }

        return ['sections' => $sections, 'invalid' => array_filter($invalid)];
    }

    /** The four checks that are on unless the policy says no. */
    private function on(string $switch): bool
    {
        return ($this->settings[$switch] ?? 'yes') === 'yes';
    }

    /** @return list<array{name: string, url: string, rate: string}> the rules with both halves, the unnumbered one first */
    private function limitRules(): array
    {
        $rules = [];
        foreach ($this->settings as $key => $url) {
            if (preg_match(self::LIMIT_URL, $key, $match) !== 1) {
                continue;
            }
            $rate = $this->settings['LIMIT_REQ_RATE' . (isset($match[1]) ? "_{$match[1]}" : '')] ?? null;
            if ($rate !== null) {
                $rules[isset($match[1]) ? (int) $match[1] : -1] = ['name' => $key, 'url' => $url, 'rate' => $rate];
            }
        }
        ksort($rules);

        return array_values($rules);
    }

    /** @return array<string, mixed>|null null without all four values, as a guess could ban shoppers */
    private function badBehavior(): ?array
    {
        $codes = $this->settings['BAD_BEHAVIOR_STATUS_CODES'] ?? null;
        $threshold = $this->settings['BAD_BEHAVIOR_THRESHOLD'] ?? null;
        $countTime = Duration::parse($this->settings['BAD_BEHAVIOR_COUNT_TIME'] ?? null, 's');
        $banTime = $this->banTime();

        return $codes === null || $threshold === null || $countTime === null || $banTime === null
            ? null
            : BadBehavior::compile($codes, (int) $threshold, $countTime, $banTime);
    }

    /** @return array{threshold: int, count_time: int, ban_time: int}|null */
    private function challengeBan(): ?array
    {
        $banTime = $this->banTime();
        if (($this->settings['USE_ANTIBOT_BAN'] ?? 'no') === 'no' || $banTime === null) {
            return null;
        }

        return [
            'threshold' => (int) ($this->settings['ANTIBOT_BAN_THRESHOLD'] ?? '5'),
            'count_time' => Duration::parse($this->settings['ANTIBOT_BAN_COUNT_TIME'] ?? '10m', 's'),
            'ban_time' => $banTime,
        ];
    }

    private function banTime(): ?int
    {
        return Duration::parse($this->settings['BAD_BEHAVIOR_BAN_TIME'] ?? null, 's');
    }
}
