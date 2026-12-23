<?php

declare(strict_types=1);

namespace Brama;

/**
 * The page loads by user agent, for the user agent signal (ADR 0011): one line per page load,
 * `<minute> <user agent>`. Clients choose the header, so nothing is counted during the request;
 * `brama ship` adds the lines up and reports only the busiest user agents of each minute.
 */
final class PageLoads
{
    /** About 30,000 page loads. Smaller than the other logs, so that ship can add up a full one under a low memory limit. */
    public const CAP = 4 * 1024 * 1024;

    public const USER_AGENT_MAX = 256;

    private readonly LineLog $log;

    public function __construct(string $file, int $cap = self::CAP)
    {
        $this->log = new LineLog($file, $cap);
    }

    public function record(?string $userAgent, int $now, ErrorCounter $errors): void
    {
        $result = $this->log->append(($now - $now % 60) . ' ' . self::name($userAgent) . "\n");
        if ($result === LineLog::FAILED) {
            $errors->increment('page_loads_failed');
        } elseif ($result === LineLog::FILLED) {
            $errors->increment('page_loads_capped');
        }
    }

    /**
     * The name a user agent is counted under: valid UTF-8 on one line, of at most USER_AGENT_MAX
     * bytes. Anything that compares a request with these counts must use it too.
     */
    public static function name(?string $userAgent): string
    {
        $name = substr($userAgent ?? '', 0, self::USER_AGENT_MAX);
        if (preg_match('//u', $name) !== 1) {
            // The cut may have split the last character; anything else that is not UTF-8 is replaced.
            $whole = (string) preg_replace('/[\xC0-\xFF][\x80-\xBF]*\z/', '', $name);
            $name = preg_match('//u', $whole) === 1 ? $whole : (string) preg_replace('/[\x80-\xFF]/', '?', $name);
        }

        return (string) preg_replace('/[\x00-\x1F\x7F]/', ' ', $name);
    }
}
