<?php

declare(strict_types=1);

namespace Brama\Ship;

use Brama\EventLog;
use Brama\Paths;

/**
 * The last events the engine logged, for a wrapper to show, such as the Magento module's admin
 * page (H7.5). Ship moves the event log away each minute and deletes what it sent, so it keeps the
 * last COUNT events of each batch in recent-events.log first. Never read on the request path.
 */
final class RecentEvents
{
    public const COUNT = 20;

    private const CHUNK = 8192;

    public function __construct(private readonly Paths $paths)
    {
    }

    /**
     * Keeps the last COUNT events of $file, an event log that ship is about to send, with those
     * kept before. A failure keeps what was kept: ship never fails for it.
     */
    public function keep(string $file): void
    {
        $lines = \array_slice([...self::tail($this->paths->recentEvents()), ...self::tail($file)], -self::COUNT);
        if ($lines === []) {
            return;
        }
        $temporary = $this->paths->recentEvents() . '.tmp-' . bin2hex(random_bytes(6));
        if (@file_put_contents($temporary, implode("\n", $lines) . "\n") === false || !@rename($temporary, $this->paths->recentEvents())) {
            @unlink($temporary);
        }
    }

    /**
     * The last COUNT events, newest first: those in the event log, not shipped yet, then those
     * ship kept. A line that is not an event is skipped.
     *
     * @return list<array<string, mixed>>
     */
    public function read(): array
    {
        $events = [];
        foreach ([...self::tail($this->paths->recentEvents()), ...self::tail($this->paths->eventLog())] as $line) {
            $event = json_decode($line, true);
            if (\is_array($event) && \is_string($event['id'] ?? null)) {
                $events[] = $event;
            }
        }

        return array_reverse(\array_slice($events, -self::COUNT));
    }

    /**
     * The last COUNT lines of $file, read from its end: an event log can hold 16 MiB.
     *
     * @return list<string>
     */
    private static function tail(string $file): array
    {
        $handle = @fopen($file, 'rb');
        if ($handle === false) {
            return [];
        }
        $size = (int) (fstat($handle)['size'] ?? 0);
        $limit = (self::COUNT + 1) * EventLog::LINE_MAX;
        $text = '';
        $at = $size;
        while ($at > 0 && substr_count($text, "\n") <= self::COUNT && \strlen($text) < $limit) {
            $read = min(self::CHUNK, $at);
            $at -= $read;
            fseek($handle, $at);
            $text = (string) fread($handle, $read) . $text;
        }
        fclose($handle);
        $lines = explode("\n", $text);
        if ($at > 0) {
            array_shift($lines);
        }

        return \array_slice(array_values(array_filter($lines, static fn (string $line): bool => $line !== '')), -self::COUNT);
    }
}
