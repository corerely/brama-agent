<?php

declare(strict_types=1);

namespace Brama\Status;

use Brama\CounterStores;
use Brama\EventLog;
use Brama\GeoDatabase;
use Brama\LineLog;
use Brama\LocalSettings;
use Brama\PageLoads;
use Brama\Paths;
use Brama\RedisStore;
use Brama\Rules;
use Brama\RulesError;
use Brama\Version;

final class Status
{
    public const SCHEMA = 1;

    public const RECENT_SECONDS = 3600;

    public const MAX_BYTES = 48 * 1024;

    public const STALE_SECONDS = 600;

    /**
     * @param \Closure(): LocalSettings $localSettings
     * @param \Closure(): array<string, mixed>|null $platform what a wrapper, such as the Magento
     *        module, reports about the application it runs in: the platform report. One that
     *        throws is left out, and named as a problem.
     * @return array<string, mixed>
     */
    public static function collect(Paths $paths, \Closure $localSettings, int $now, ?\Closure $platform = null): array
    {
        $problems = [];

        $report = null;
        if ($platform !== null) {
            try {
                $report = $platform();
            } catch (\Throwable $e) {
                $problems[] = "The platform report failed: {$e->getMessage()}";
            }
        }

        $disabled = is_file($paths->killSwitch());
        if ($disabled) {
            $problems[] = "The kill switch {$paths->killSwitch()} is on";
        }

        $rules = Rules::load($paths);
        if ($rules instanceof RulesError) {
            $problems[] = "No rules are loaded: {$rules->value}";
        }

        $store = $rules instanceof RulesError ? null : self::store($rules, $paths, $now);
        if ($store['redis_down'] ?? false) {
            $problems[] = 'Redis failed in the last ' . RedisStore::DOWN_SECONDS . ' seconds; limits and bans are not checked meanwhile';
        }

        $sync = self::json($paths->syncStatus());
        $ship = self::json($paths->shipStatus());
        array_push($problems, ...self::syncProblems($sync, $now), ...self::shipProblems($ship, $now));
        $selfCheck = self::json($paths->selfCheckStatus());
        array_push($problems, ...self::selfCheckProblems($localSettings, $selfCheck));
        $crawlers = self::json($paths->crawlersStatus());
        array_push($problems, ...self::crawlerProblems($paths, $crawlers, $now));

        $errors = Errors::read($paths);
        foreach (Errors::PROBLEMS as $name) {
            if (isset($errors[$name]) && $errors[$name]['last'] >= $now - self::RECENT_SECONDS) {
                $problems[] = "{$name} was counted at " . self::utc($errors[$name]['last']) . ", {$errors[$name]['count']} times in all";
            }
        }

        $status = [
            'schema' => self::SCHEMA,
            'generated_at' => $now,
            // The release Brama Cloud looks up to see what this agent supports (ADR 0012).
            'engine' => Version::NUMBER,
            'agent_id' => AgentId::read($paths),
            'host' => (string) gethostname(),
            'state' => $disabled || $rules instanceof RulesError ? 'off' : $rules->mode->value,
            'problems' => $problems,
            'rules' => $rules instanceof RulesError ? ['version' => null, 'error' => $rules->value] : ['version' => $rules->version, 'mode' => $rules->mode->value],
            // The bundle the rules were last compiled from, and when a sync last succeeded.
            'policy_version' => self::int($sync['bundle']['version'] ?? null),
            'issued_at' => self::int($sync['bundle']['issued_at'] ?? null),
            'last_sync' => self::int($sync['last_success'] ?? null),
            'store' => $store,
            'sync' => $sync,
            'ship' => $ship,
            'self_check' => $selfCheck,
            'crawlers' => $crawlers,
            'logs' => [
                'stats' => ['bytes' => self::size($paths->statsLog()), 'cap' => LineLog::CAP],
                'page_loads' => ['bytes' => self::size($paths->pageLoadsLog()), 'cap' => PageLoads::CAP],
                'events' => ['bytes' => self::size($paths->eventLog()), 'cap' => EventLog::CAP],
            ],
            'errors' => (object) $errors,
        ] + ($report === null ? [] : ['platform' => $report]);

        $databases = $rules instanceof Rules ? self::databases($rules) : [];
        if ($databases !== []) {
            $status['databases'] = $databases;
        }

        return self::fit($status);
    }

    /**
     * @param array<string, mixed> $status
     * @return array<string, mixed>
     */
    private static function fit(array $status): array
    {
        if (\strlen((string) json_encode($status, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)) <= self::MAX_BYTES
            || !\is_array($status['sync']['invalid'] ?? null)) {
            return $status;
        }
        foreach ($status['sync']['invalid'] as $section => $kinds) {
            foreach (\is_array($kinds) ? $kinds : [] as $kind => $summary) {
                if (\is_array($summary)) {
                    unset($status['sync']['invalid'][$section][$kind]['entries']);
                }
            }
        }

        return $status;
    }

    /** @return array<string, string> */
    private static function databases(Rules $rules): array
    {
        $databases = $rules->section('databases');
        $months = [];
        foreach (GeoDatabase::KINDS as $kind => $_) {
            $entry = GeoDatabase::manifest($databases[$kind] ?? null);
            if ($entry !== null) {
                $months[$kind] = $entry['month'];
            }
        }

        return $months;
    }

    /** @return array<string, mixed> */
    private static function store(Rules $rules, Paths $paths, int $now): array
    {
        if ($rules->section('redis') !== null) {
            $marked = @filemtime($paths->redisDown());

            return ['driver' => 'redis', 'inferred' => true, 'redis_down' => $marked !== false && $now - $marked < RedisStore::DOWN_SECONDS];
        }

        return ['driver' => CounterStores::phpFpmHasApcu() ? 'apcu' : 'file', 'inferred' => true];
    }

    /**
     * @param array<string, mixed>|null $sync
     * @return list<string>
     */
    private static function syncProblems(?array $sync, int $now): array
    {
        if ($sync === null) {
            return ['Sync has never run'];
        }
        $problems = [];
        if (($sync['result'] ?? null) === 'failed') {
            $problems[] = 'Sync is failing, the rules are kept: ' . self::text($sync['error'] ?? null);
        }
        if (($sync['result'] ?? null) === 'no_bundle') {
            $problems[] = 'Brama Cloud has no bundle for this site yet';
        }
        if (\is_int($sync['last_attempt'] ?? null) && $sync['last_attempt'] < $now - self::STALE_SECONDS) {
            $problems[] = 'Sync last ran at ' . self::utc($sync['last_attempt']);
        }

        return $problems;
    }

    /**
     * @param array<string, mixed>|null $ship
     * @return list<string>
     */
    private static function shipProblems(?array $ship, int $now): array
    {
        if ($ship === null) {
            return [];
        }
        $problems = [];
        if (($ship['result'] ?? null) === 'failed') {
            $since = \is_int($ship['failing_since'] ?? null) ? ' since ' . self::utc($ship['failing_since']) : '';
            $problems[] = "Ship is failing{$since}, the data is kept: " . self::text($ship['error'] ?? null);
        }
        if (\is_int($ship['last_attempt'] ?? null) && $ship['last_attempt'] < $now - self::STALE_SECONDS) {
            $problems[] = 'Ship last ran at ' . self::utc($ship['last_attempt']);
        }

        return $problems;
    }

    /**
     * @param array<string, mixed>|null $crawlers
     * @return list<string>
     */
    private static function crawlerProblems(Paths $paths, ?array $crawlers, int $now): array
    {
        $problems = [];
        if (($crawlers['result'] ?? null) === 'failed') {
            $problems[] = 'The crawler check failed: ' . self::text($crawlers['error'] ?? null);
        }
        $oldest = null;
        foreach ([$paths->renewalQueue(), $paths->crawlerQueue(), $paths->refusedQueue(), $paths->dnsQueue()] as $queue) {
            foreach ([$queue, "{$queue}.taken"] as $file) {
                // Each line starts with the time it was queued, the first line's being the oldest.
                $queued = is_file($file) ? (int) @file_get_contents($file, false, null, 0, 20) : 0;
                if ($queued > 0 && $queued < ($oldest ?? $now - self::STALE_SECONDS)) {
                    $oldest = $queued;
                }
            }
        }
        if ($oldest !== null) {
            $problems[] = 'Addresses have waited for the crawler check since ' . self::utc($oldest) . ': run `brama crawlers` every minute, which Magento\'s cron does as brama_crawlers';
        }

        return $problems;
    }

    /**
     * @param array<string, mixed>|null $selfCheck
     * @return list<string>
     */
    private static function selfCheckProblems(\Closure $localSettings, ?array $selfCheck): array
    {
        $problems = [];
        // Local settings that cannot be read already fail sync, which reports why.
        try {
            $local = $localSettings();
            if ($local->selfCheckUrls === []) {
                $problems[] = "SELF_CHECK_URLS in {$local->source} is empty, so sync does not check the shop after a rules change";
            }
        } catch (\RuntimeException) {
        }
        if ($selfCheck !== null && ($selfCheck['result'] ?? null) !== 'passed') {
            $at = \is_int($selfCheck['checked_at'] ?? null) ? ' at ' . self::utc($selfCheck['checked_at']) : '';
            $problems[] = "The self-check{$at} did not pass: " . self::text($selfCheck['message'] ?? null);
        }

        return $problems;
    }

    /** @return array<string, mixed>|null */
    private static function json(string $file): ?array
    {
        $data = json_decode((string) @file_get_contents($file), true);

        return \is_array($data) ? $data : null;
    }

    private static function size(string $file): int
    {
        clearstatcache(true, $file);

        return (int) @filesize($file);
    }

    private static function int(mixed $value): ?int
    {
        return \is_int($value) ? $value : null;
    }

    private static function text(mixed $value): string
    {
        return \is_string($value) ? $value : 'no reason recorded';
    }

    private static function utc(int $time): string
    {
        return gmdate('Y-m-d H:i:s', $time) . ' UTC';
    }
}
