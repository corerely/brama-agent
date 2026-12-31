<?php

declare(strict_types=1);

namespace Brama;

/**
 * Verified crawlers (ADR 0013): the saved result for each address and the queue of addresses to
 * check. Requests read the results and fill the queue, and `brama crawlers` empties it and writes
 * the results. No DNS happens here.
 */
final class Crawlers
{
    private const VERIFIED_SECONDS = 86400;
    private const NOT_VERIFIED_SECONDS = 3600;
    private const QUEUED_SECONDS = 120;
    private const PUT_OFF_SECONDS = 600;
    private const RENEW_SECONDS = 43200;
    public const QUEUE_CAP = 16 * 1024;
    private const CRAWLER_AGENT = '/bot|crawl|spider|slurp/i';

    private readonly FileStore $files;
    private readonly string $redisPrefix;
    private readonly ?string $suffixScope;
    /** @var array<string, array{state: string, names: list<string>, checked: int, renew: bool}|null> */
    private array $results = [];

    /**
     * @param list<string> $suffixes
     * @param list<string> $crawlerSuffixes
     */
    public function __construct(
        private readonly Paths $paths,
        private readonly ?RedisStore $redis = null,
        public readonly array $suffixes = [],
        public readonly bool $checkOrdinary = false,
        private readonly array $crawlerSuffixes = [],
    ) {
        $this->files = new FileStore($paths->crawlersDir(), createOnRead: $redis === null);
        $this->redisPrefix = 'crawlers:' . hash('sha256', $paths->dataDir) . ':';
        $this->suffixScope = $suffixes === [] ? null : hash('sha256', implode(' ', $suffixes));
    }

    public static function fromRules(Paths $paths, Rules $rules, CounterStore $store): ?self
    {
        $crawlerSuffixes = $rules->section('whitelist')['rdns'] ?? [];
        $blacklist = $rules->section('blacklist');
        $blocked = $blacklist['rdns'] ?? [];
        $suffixes = array_unique([
            ...$crawlerSuffixes,
            ...$blocked,
            ...($blacklist['ignore_rdns'] ?? []),
            ...($rules->section('greylist')['rdns'] ?? []),
        ]);
        if ($suffixes === []) {
            return null;
        }
        sort($suffixes, SORT_STRING);

        return new self($paths, $store instanceof RedisStore ? $store : null, $suffixes, $blocked !== [], $crawlerSuffixes);
    }

    /** The public address used as the result key, with IPv4-mapped IPv6 written as IPv4. */
    public static function address(?string $ip): ?string
    {
        $address = IpNetworks::publicAddress($ip);

        return $address === null ? null : (string) inet_ntop($address);
    }

    /** The host name the address was verified as in the last 24 hours. */
    public function verifiedName(string $ip, ErrorCounter $errors): ?string
    {
        return $this->verifiedNames($ip, $errors)[0] ?? null;
    }

    /** @return list<string> */
    public function verifiedNames(string $ip, ErrorCounter $errors): array
    {
        $address = self::address($ip);

        return $address === null ? [] : $this->result($address, $errors)['names'] ?? [];
    }

    /**
     * Leaves the address for `brama crawlers` to check, if it is one to check: its user agent looks
     * like a crawler's, a check refused it, or the blacklist needs its name. An address with a
     * verified result is only queued when it is due for renewal.
     *
     * @param bool $refused whether a check refused, challenged or would have refused the request
     */
    public function queue(Request $request, bool $refused, int $now, ErrorCounter $errors): void
    {
        $ip = self::address($request->ip);
        if ($ip === null) {
            return;
        }

        try {
            $ordinary = false;
            $result = $this->result($ip, $errors);
            if ($result !== null && ($result['state'] !== 'verified'
                || (!$result['renew'] && $now - $result['checked'] <= self::RENEW_SECONDS))) {
                return;
            }
            if ($result !== null && ($this->suffixes === [] || self::matchesSuffix($result['names'], $this->crawlerSuffixes))) {
                $queue = $this->paths->renewalQueue();
            } elseif (preg_match(self::CRAWLER_AGENT, $request->userAgent ?? '') === 1) {
                $queue = $this->paths->crawlerQueue();
            } elseif ($refused || (!$this->checkOrdinary && $result !== null && self::matchesSuffix($result['names'], $this->suffixes))) {
                $queue = $this->paths->refusedQueue();
            } elseif ($this->checkOrdinary) {
                $ordinary = true;
                $queue = $this->paths->dnsQueue();
            } else {
                return;
            }

            // A key of its own, so that the mark never replaces a result.
            $mark = self::mark($ip, $result !== null, $ordinary);
            if ($this->get($mark) !== null) {
                return;
            }
            $appended = (new LineLog($queue, self::QUEUE_CAP))->append("{$now} {$ip}\n");
            if ($appended === LineLog::FAILED) {
                $errors->increment('crawlers_failed');
            } elseif ($appended !== LineLog::FULL) {
                $this->set($mark, '1', self::QUEUED_SECONDS);
            }
        } catch (StoreException) {
            $errors->increment('crawlers_failed');
        }
    }

    /**
     * @param list<string> $names
     * @param list<string> $suffixes
     */
    private static function matchesSuffix(array $names, array $suffixes): bool
    {
        foreach ($names as $name) {
            foreach ($suffixes as $suffix) {
                if (str_ends_with($name, $suffix)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** @throws StoreException */
    public function saveVerified(string $ip, string $name, int $now): void
    {
        $this->saveVerifiedNames($ip, [$name], $now);
    }

    /**
     * @param non-empty-list<string> $names
     * @throws StoreException
     */
    public function saveVerifiedNames(string $ip, array $names, int $now, bool $ordinary = false, bool $complete = true): void
    {
        $this->save($ip, ['state' => 'verified', 'names' => $names, 'checked' => $now, 'complete' => $complete], self::VERIFIED_SECONDS);
        // The next crawler in the same IPv6 network need not wait for the mark to run out.
        $this->delete(self::mark($ip, false, $ordinary));
    }

    /** @throws StoreException */
    public function saveNotVerified(string $ip): void
    {
        $this->save($ip, ['state' => 'not_verified'], self::NOT_VERIFIED_SECONDS);
    }

    /**
     * Keeps an address whose own DNS is broken out of the queue for a while, and its result as it is.
     *
     * @throws StoreException
     */
    public function putOff(string $ip, bool $ordinary = false): void
    {
        $renewal = !$ordinary && $this->get("result:{$ip}") !== null;
        $this->set(self::mark($ip, $renewal, $ordinary), '1', self::PUT_OFF_SECONDS);
    }

    /**
     * The key that keeps an address out of the queue: one for a whole IPv6 /64, which a single host
     * can use, but a verified crawler's own for its renewal.
     */
    private static function mark(string $ip, bool $renewal, bool $ordinary): string
    {
        if ($ordinary) {
            return "queued:ordinary:{$ip}";
        }

        $binary = (string) inet_pton($ip);

        return 'queued:' . ($renewal || \strlen($binary) === 4 ? $ip : bin2hex(substr($binary, 0, 8)));
    }

    /** @param array<string, mixed> $result */
    private function save(string $ip, array $result, int $ttl): void
    {
        unset($this->results[$ip]);
        $result['scope'] = $this->suffixScope;
        $key = "result:{$ip}";
        $value = (string) json_encode($result, JSON_INVALID_UTF8_SUBSTITUTE);
        if ($this->saveToRedis($key, $value, $ttl)) {
            return;
        }
        if ($this->redis !== null) {
            $result['expires'] = time() + $ttl;
            $value = (string) json_encode($result, JSON_INVALID_UTF8_SUBSTITUTE);
            $ttl = self::VERIFIED_SECONDS;
        }
        $this->files->set($key, $value, $ttl);
    }

    /** @return array{state: string, names: list<string>, checked: int, renew: bool}|null */
    private function result(string $ip, ErrorCounter $errors): ?array
    {
        if (array_key_exists($ip, $this->results)) {
            return $this->results[$ip];
        }

        try {
            $saved = $this->get("result:{$ip}");
            $result = $saved === null ? null : $this->decode($saved, $errors);
        } catch (StoreException) {
            $errors->increment('crawlers_failed');
            $result = null;
        }

        return $this->results[$ip] = $result;
    }

    /** @return array{state: string, names: list<string>, checked: int, renew: bool}|null */
    private function decode(string $saved, ErrorCounter $errors): ?array
    {
        $result = json_decode($saved, true);
        if (\is_array($result)) {
            if (isset($result['expires']) && $result['expires'] <= time()) {
                return null;
            }
            $scopeChanged = $this->suffixScope !== null && isset($result['scope']) && $result['scope'] !== $this->suffixScope;
            if (($result['state'] ?? null) === 'not_verified') {
                return $scopeChanged ? null : ['state' => 'not_verified', 'names' => [], 'checked' => 0, 'renew' => false];
            }
            if (($result['state'] ?? null) === 'verified' && \is_int($result['checked'] ?? null)) {
                $names = $result['names'] ?? (\is_string($result['name'] ?? null) ? [$result['name']] : []);
                if (\is_array($names) && $names !== [] && array_is_list($names) && array_filter($names, is_string(...)) === $names) {
                    return [
                        'state' => 'verified',
                        'names' => $names,
                        'checked' => $result['checked'],
                        'renew' => $scopeChanged || ($result['complete'] ?? true) === false,
                    ];
                }
            }
        }
        $errors->increment('crawlers_failed');

        return null;
    }

    /** @throws StoreException */
    private function get(string $key): ?string
    {
        $saved = $this->files->get($key);
        if ($saved !== null) {
            return $saved;
        }
        try {
            return $this->redis?->get($this->redisPrefix . $key);
        } catch (StoreException) {
            return null;
        }
    }

    /** @throws StoreException */
    private function set(string $key, string $value, int $ttl): void
    {
        if (!$this->saveToRedis($key, $value, $ttl)) {
            $this->files->set($key, $value, $ttl);
        }
    }

    /** @throws StoreException */
    private function saveToRedis(string $key, string $value, int $ttl): bool
    {
        if ($this->redis === null) {
            return false;
        }
        try {
            $this->redis->set($this->redisPrefix . $key, $value, $ttl);
        } catch (StoreException) {
            return false;
        }
        $this->files->delete($key);

        return true;
    }

    /** @throws StoreException */
    private function delete(string $key): void
    {
        try {
            $this->redis?->delete($this->redisPrefix . $key);
        } catch (StoreException) {
        }
        $this->files->delete($key);
    }
}
