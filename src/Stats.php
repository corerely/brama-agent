<?php

declare(strict_types=1);

namespace Brama;

/**
 * The per-minute counters: one line per checked request, `<minute> <mode> <counter>`, appended to
 * a file that `brama ship` adds up. The minute is the Unix time it starts at, and the counter is
 * the Decision's, or "allowed" when no check decided. A counter can contain spaces, because
 * limited_uri_<rule> holds the rule's pattern, so it is always the last field.
 *
 * Not the counter store: every request writes the same few counters, and the file store would
 * drop most of them under load or make every request queue on one lock, while cron cannot read
 * php-fpm's APCu. Short appends from separate processes do not interleave on a local filesystem,
 * so no lock is taken. See docs/spikes/C3.1-counters.md.
 */
final class Stats
{
    public const ALLOWED = 'allowed';

    private readonly LineLog $log;

    public function __construct(string $file, int $cap = LineLog::CAP)
    {
        $this->log = new LineLog($file, $cap);
    }

    public function record(SecurityMode $mode, ?Decision $decision, int $now, ErrorCounter $errors): void
    {
        $this->append($mode, $decision->counter ?? self::ALLOWED, $now, $errors);
    }

    public function recordFeature(SecurityMode $mode, string $feature, string $activity, int $now, ErrorCounter $errors): void
    {
        if (preg_match('/^[a-z][a-z0-9_]{0,31}$/D', $feature) !== 1 || preg_match('/^[a-z][a-z0-9_]{0,31}$/D', $activity) !== 1) {
            throw new \InvalidArgumentException('Feature counters require short identifiers');
        }

        $this->append($mode, "feature_{$feature}_{$activity}", $now, $errors);
    }

    private function append(SecurityMode $mode, string $counter, int $now, ErrorCounter $errors): void
    {
        $result = $this->log->append(($now - $now % 60) . " {$mode->value} {$counter}\n");
        if ($result === LineLog::FAILED) {
            $errors->increment('stats_failed');
        } elseif ($result === LineLog::FILLED) {
            $errors->increment('stats_capped');
        }
    }
}
