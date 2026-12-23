<?php

declare(strict_types=1);

namespace Brama\Ship;

use Brama\ErrorCounter;
use Brama\Sync\Files;
use Brama\Sync\SyncFailed;

final class Outbox
{
    public const SCHEMA = 1;

    public const CAP = 64 * 1024 * 1024;

    public const MAX_AGE_SECONDS = 30 * 86400;

    private const ID = '/^\d+-[0-9a-f]{16}$/D';
    /** Stats' line, with SecurityMode's values; PHP 8.1 cannot read an enum's value in a constant. */
    private const STATS_LINE = '/^(\d+) (block|detect) ([^\x00-\x1F]+)\n\z/D';

    /** PageLoads' line. */
    private const PAGE_LOAD_LINE = '/^(\d+) ([^\x00-\x1F\x7F]*)\n\z/D';

    /** The user agents reported for each minute, each with at least this many page loads. */
    public const BUSIEST = 20;
    public const LEAST_LOADS = 5;

    /** Clients choose their user agents, so past this many held at once only the busiest are kept. */
    private const HELD = 20_000;

    public function __construct(private readonly string $dir)
    {
    }

    public static function newId(int $now): string
    {
        return $now . '-' . bin2hex(random_bytes(8));
    }

    public static function isId(string $id): bool
    {
        return preg_match(self::ID, $id) === 1;
    }

    /** @throws ShipFailed */
    public function add(string $id, ?string $stats, ?string $pages, ?string $events, ErrorCounter $errors): void
    {
        $this->makeDir();
        $counters = $stats === null ? $this->rows($id, 'counters') : $this->countStats($stats, $errors);
        $pageLoads = $pages === null ? $this->rows($id, 'page_loads') : $this->countPageLoads($pages, $errors);
        if ($events !== null) {
            $this->copyEvents($id, $events, $errors);
        }

        $header = json_encode([
            'schema' => self::SCHEMA,
            'batch' => $id,
            'counters' => $counters,
            'page_loads' => $pageLoads,
        ], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        try {
            Files::replace($this->header($id), $header . "\n");
        } catch (SyncFailed $e) {
            throw new ShipFailed($e->getMessage());
        }
    }

    private function has(string $id): bool
    {
        return is_file($this->header($id));
    }

    /** @return list<string> */
    public function ids(): array
    {
        $ids = [];
        foreach (glob($this->dir . '/*.json') ?: [] as $file) {
            $id = basename($file, '.json');
            if (self::isId($id)) {
                $ids[] = $id;
            }
        }
        usort($ids, self::compare(...));

        return $ids;
    }

    /**
     * @param array<string, mixed>|null $status
     * @throws ShipFailed
     */
    public function body(string $id, ErrorCounter $errors, ?array $status = null): string
    {
        $header = @file_get_contents($this->header($id));
        if ($header === false) {
            throw new ShipFailed("Cannot read batch {$id}");
        }
        $decoded = json_decode($header, true);
        $withStatus = $status !== null && \is_array($decoded) ? json_encode($decoded + ['status' => $status], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) : false;
        if ($withStatus !== false) {
            $header = $withStatus . "\n";
        }
        $events = is_file($this->events($id)) ? $this->events($id) : null;

        $body = self::compress($header, $events);
        if ($body === null) {
            $this->dropEvents($id);
            $errors->increment('ship_events_dropped');
            $body = (string) self::compress($header, null);
        }

        return $body;
    }

    public function dropEvents(string $id): bool
    {
        return @unlink($this->events($id));
    }

    public function remove(string $id): void
    {
        @unlink($this->events($id));
        @unlink($this->header($id));
    }

    public function trim(int $now, int $cap, ErrorCounter $errors): void
    {
        foreach (glob($this->dir . '/.*.tmp-*') ?: [] as $file) {
            @unlink($file);
        }
        foreach (glob($this->dir . '/*.events.gz') ?: [] as $file) {
            if (!$this->has(basename($file, '.events.gz'))) {
                @unlink($file);
            }
        }
        foreach ($this->ids() as $id) {
            if ((int) $id < $now - self::MAX_AGE_SECONDS) {
                $this->remove($id);
                $errors->increment('ship_batches_dropped');
            }
        }

        $ids = $this->ids();
        $bytes = $this->bytes();
        foreach ($ids as $id) {
            if ($bytes <= $cap) {
                return;
            }
            $size = (int) @filesize($this->events($id));
            if ($size > 0 && @unlink($this->events($id))) {
                $bytes -= $size;
                $errors->increment('ship_events_dropped');
            }
        }
        foreach ($ids as $id) {
            if ($bytes <= $cap) {
                return;
            }
            $bytes -= (int) @filesize($this->header($id));
            $this->remove($id);
            $errors->increment('ship_batches_dropped');
        }
    }

    /** @return array{batches: int, bytes: int} */
    public function size(): array
    {
        clearstatcache();

        return ['batches' => \count($this->ids()), 'bytes' => $this->bytes()];
    }

    public static function compare(string $a, string $b): int
    {
        return [(int) $a, $a] <=> [(int) $b, $b];
    }

    private static function compress(string $header, ?string $events): ?string
    {
        $deflate = deflate_init(ZLIB_ENCODING_GZIP);
        $body = deflate_add($deflate, $header, ZLIB_NO_FLUSH);
        if ($events !== null) {
            $in = @gzopen($events, 'rb');
            if ($in === false) {
                return null;
            }
            try {
                while (!gzeof($in)) {
                    $chunk = gzread($in, 1 << 16);
                    if ($chunk === false) {
                        return null;
                    }
                    $body .= deflate_add($deflate, $chunk, ZLIB_NO_FLUSH);
                }
            } finally {
                gzclose($in);
            }
        }

        return $body . deflate_add($deflate, '', ZLIB_FINISH);
    }

    /** @return list<array<string, mixed>> the rows a batch already in the outbox has */
    private function rows(string $id, string $kind): array
    {
        $header = json_decode((string) @file_get_contents($this->header($id)), true);

        return \is_array($header[$kind] ?? null) ? $header[$kind] : [];
    }

    /** @return list<array{minute: int, mode: string, counter: string, count: int}> */
    private function countStats(string $file, ErrorCounter $errors): array
    {
        $in = @fopen($file, 'r');
        if ($in === false) {
            throw new ShipFailed("Cannot read {$file}");
        }
        $counts = [];
        try {
            while (($line = fgets($in)) !== false) {
                if (preg_match(self::STATS_LINE, $line, $match) !== 1) {
                    $errors->increment('ship_line_invalid');
                    continue;
                }
                $key = "{$match[1]} {$match[2]} {$match[3]}";
                $counts[$key] = ($counts[$key] ?? 0) + 1;
            }
        } finally {
            fclose($in);
        }
        ksort($counts, SORT_STRING);

        $counters = [];
        foreach ($counts as $key => $count) {
            [$minute, $mode, $counter] = explode(' ', (string) $key, 3);
            $counters[] = ['minute' => (int) $minute, 'mode' => $mode, 'counter' => $counter, 'count' => $count];
        }

        return $counters;
    }

    /**
     * The busiest user agents of each minute, by page loads. An approximate count: a user agent
     * dropped while many are held loses the page loads it had until then.
     *
     * @return list<array{minute: int, user_agent: string, loads: int}>
     */
    private function countPageLoads(string $file, ErrorCounter $errors): array
    {
        $in = @fopen($file, 'r');
        if ($in === false) {
            throw new ShipFailed("Cannot read {$file}");
        }
        $minutes = [];
        $held = 0;
        try {
            while (($line = fgets($in)) !== false) {
                if (preg_match(self::PAGE_LOAD_LINE, $line, $match) !== 1) {
                    $errors->increment('ship_line_invalid');
                    continue;
                }
                [, $minute, $userAgent] = $match;
                if (isset($minutes[$minute][$userAgent])) {
                    ++$minutes[$minute][$userAgent];
                    continue;
                }
                $minutes[$minute][$userAgent] = 1;
                if (++$held > self::HELD) {
                    $minutes = array_map(static fn (array $loads): array => self::busiest($loads, 10 * self::BUSIEST), $minutes);
                    $held = 0;
                }
            }
        } finally {
            fclose($in);
        }
        ksort($minutes);

        $rows = [];
        foreach ($minutes as $minute => $loads) {
            foreach (self::busiest($loads, self::BUSIEST) as $userAgent => $count) {
                if ($count >= self::LEAST_LOADS) {
                    $rows[] = ['minute' => $minute, 'user_agent' => (string) $userAgent, 'loads' => $count];
                }
            }
        }

        return $rows;
    }

    /**
     * @param array<array-key, int> $loads by user agent
     * @return array<array-key, int> the $most busiest, the busiest first
     */
    private static function busiest(array $loads, int $most): array
    {
        arsort($loads);

        return \array_slice($loads, 0, $most, true);
    }

    private function copyEvents(string $id, string $file, ErrorCounter $errors): void
    {
        $in = @fopen($file, 'r');
        if ($in === false) {
            throw new ShipFailed("Cannot read {$file}");
        }
        $temporary = "{$this->dir}/.{$id}.events.gz.tmp-" . bin2hex(random_bytes(6));
        $out = @gzopen($temporary, 'wb6');
        if ($out === false) {
            fclose($in);
            throw new ShipFailed("Cannot create {$temporary}");
        }

        $copied = 0;
        $written = true;
        while (($line = fgets($in)) !== false) {
            if (!str_ends_with($line, "\n") || !str_starts_with($line, '{') || !\is_array(json_decode($line, true))) {
                $errors->increment('ship_line_invalid');
                continue;
            }
            $written = $written && gzwrite($out, $line) === \strlen($line);
            $copied++;
        }
        fclose($in);
        $written = gzclose($out) && $written;

        if ($copied === 0 || !$written || !@rename($temporary, $this->events($id))) {
            @unlink($temporary);
            if ($copied > 0) {
                throw new ShipFailed("Cannot write the events of batch {$id}");
            }
        }
    }

    private function bytes(): int
    {
        $bytes = 0;
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            $bytes += (int) @filesize($file);
        }

        return $bytes;
    }

    private function makeDir(): void
    {
        if (!is_dir($this->dir) && !@mkdir($this->dir, 0o775, true) && !is_dir($this->dir)) {
            throw new ShipFailed("Cannot create {$this->dir}");
        }
    }

    private function header(string $id): string
    {
        return "{$this->dir}/{$id}.json";
    }

    private function events(string $id): string
    {
        return "{$this->dir}/{$id}.events.gz";
    }
}
