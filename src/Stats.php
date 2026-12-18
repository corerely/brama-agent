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
    public const CAP = 16 * 1024 * 1024;

    public const ALLOWED = 'allowed';

    public function __construct(private readonly string $file, private readonly int $cap = self::CAP)
    {
    }

    public function record(SecurityMode $mode, ?Decision $decision, int $now, ErrorCounter $errors): void
    {
        $line = ($now - $now % 60) . " {$mode->value} " . ($decision->counter ?? self::ALLOWED) . "\n";

        $file = @fopen($this->file, 'a');
        if ($file === false) {
            $errors->increment('stats_failed');

            return;
        }

        try {
            $size = fstat($file)['size'] ?? 0;
            if ($size >= $this->cap) {
                return;
            }
            if (@fwrite($file, $line) !== \strlen($line)) {
                $errors->increment('stats_failed');
            } elseif ($size + \strlen($line) >= $this->cap) {
                $errors->increment('stats_capped');
            }
        } finally {
            fclose($file);
        }
    }
}
