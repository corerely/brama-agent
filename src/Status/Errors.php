<?php

declare(strict_types=1);

namespace Brama\Status;

use Brama\Paths;

final class Errors
{
    public const PROBLEMS = [
        'agent_failed',
        'apcu_emptied',
        'block_failed',
        'challenge_failed',
        'crawlers_failed',
        'event_log_capped',
        'event_log_failed',
        'geo_failed',
        'page_loads_capped',
        'page_loads_failed',
        'redirect_failed',
        'regex_failed',
        'ship_batches_dropped',
        'ship_events_dropped',
        'ship_line_invalid',
        'ship_rejected',
        'stats_capped',
        'stats_failed',
        'store_failed',
        'sync_database_failed',
    ];

    public const OTHERS = [
        'rules_invalid',
        'rules_missing',
        'rules_unreadable',
        'rules_wrong_schema',
        'ship_failed',
        'sync_failed',
        'uri_invalid',
    ];

    /** @return array<string, array{count: int, last: int}> */
    public static function read(Paths $paths): array
    {
        $counts = [];
        foreach ([...self::PROBLEMS, ...self::OTHERS] as $name) {
            $hash = sha1("error:{$name}");
            $file = $paths->errorsDir() . '/' . substr($hash, 0, 2) . "/{$hash}";
            $handle = @fopen($file, 'r');
            if ($handle === false) {
                continue;
            }
            flock($handle, LOCK_SH);
            $entry = @unserialize((string) stream_get_contents($handle), ['allowed_classes' => false]);
            $stat = fstat($handle);
            fclose($handle);
            if (\is_array($entry) && \is_int($entry['v'] ?? null) && $stat !== false) {
                $counts[$name] = ['count' => $entry['v'], 'last' => $stat['mtime']];
            }
        }
        ksort($counts);

        return $counts;
    }
}
