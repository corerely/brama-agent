<?php

declare(strict_types=1);

namespace Brama\Ship;

use Brama\ErrorCounter;
use Brama\LocalSettings;
use Brama\Paths;
use Brama\Status\AgentId;
use Brama\Status\Status;
use Brama\Sync\Files;
use Brama\Sync\SyncFailed;

final class Ship
{
    public const SENT = 0;
    public const FAILED = 1;
    public const RUNNING = 3;

    public const WAIT_SECONDS = 5;

    private const REJECTED = [400, 413, 422];

    private const KINDS = ['stats', 'pages', 'events'];

    private readonly \Closure $sleep;

    /**
     * @param \Closure(): LocalSettings $localSettings called once a run holds the lock; a
     *        \RuntimeException it throws fails the run. bin/brama passes LocalSettings::localEnv()
     * @param resource|null $stderr
     * @param \Closure(int): void|null $sleep
     * @param string|null $caFile a CA file to trust instead of the system's, for the tests' stub
     * @param \Closure(): array<string, mixed>|null $platform a wrapper's platform report, which goes
     *        in the status (Status::collect); bin/brama has none
     */
    public function __construct(
        private readonly Paths $paths,
        private readonly \Closure $localSettings,
        private readonly ErrorCounter $errors,
        private $stderr = null,
        ?\Closure $sleep = null,
        private readonly int $cap = Outbox::CAP,
        private readonly ?string $caFile = null,
        private readonly ?\Closure $platform = null,
    ) {
        $this->sleep = $sleep ?? static function (int $seconds): void {
            sleep($seconds);
        };
    }

    public function run(int $now): int
    {
        $lock = @fopen($this->paths->shipLock(), 'c');
        if ($lock === false) {
            return $this->finish($now, "Cannot open {$this->paths->shipLock()}");
        }
        // Quiet: a run catching up after an outage can take longer than a minute, and cron mails what is printed.
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            fclose($lock);

            return self::RUNNING;
        }

        try {
            $error = null;
            $this->ship($now);
        } catch (ShipFailed $e) {
            $error = $e->getMessage();
        }
        $result = $this->finish($now, $error);
        flock($lock, LOCK_UN);
        fclose($lock);

        return $result;
    }

    private function ship(int $now): void
    {
        if (!\function_exists('curl_init')) {
            throw new ShipFailed('The curl extension is not loaded');
        }
        try {
            $local = ($this->localSettings)();
            $cloud = new Ingest($local, $this->caFile);
        } catch (\RuntimeException $e) {
            throw new ShipFailed($e->getMessage());
        }
        $outbox = new Outbox($this->paths->outboxDir());

        $this->spoolToOutbox($outbox, $now);
        $this->rotate($now);
        $this->spoolToOutbox($outbox, $now);
        if ($outbox->ids() === []) {
            $outbox->add(Outbox::newId($now), null, null, null, $this->errors);
        }
        $outbox->trim($now, $this->cap, $this->errors);

        $report = $this->status($local, $now);
        foreach ($outbox->ids() as $id) {
            $status = $cloud->post($outbox->body($id, $this->errors, $report));
            if ($status === 413 && $outbox->dropEvents($id)) {
                $this->errors->increment('ship_events_dropped');
                $this->say("Brama Cloud refused batch {$id} as too large; its events are dropped and its counts sent alone");
                $status = $cloud->post($outbox->body($id, $this->errors, $report));
            }
            if ($status >= 200 && $status < 300) {
                $outbox->remove($id);
            } elseif (\in_array($status, self::REJECTED, true)) {
                $outbox->remove($id);
                $this->errors->increment('ship_rejected');
                $this->say("Brama Cloud rejected batch {$id} with {$status}; it is dropped");
            } else {
                throw new ShipFailed("Brama Cloud answered {$status}");
            }
        }
    }

    /** @return array<string, mixed>|null */
    private function status(LocalSettings $local, int $now): ?array
    {
        try {
            AgentId::ensure($this->paths);

            return Status::collect($this->paths, static fn (): LocalSettings => $local, $now, $this->platform);
        } catch (\Throwable) {
            return null;
        }
    }

    private function rotate(int $now): void
    {
        $live = ['stats' => $this->paths->statsLog(), 'pages' => $this->paths->pageLoadsLog(), 'events' => $this->paths->eventLog()];
        if (array_filter($live, is_file(...)) === []) {
            return;
        }

        $spool = $this->paths->spoolDir();
        if (!is_dir($spool) && !@mkdir($spool, 0o775, true) && !is_dir($spool)) {
            throw new ShipFailed("Cannot create {$spool}");
        }
        $id = Outbox::newId($now);
        foreach ($live as $kind => $file) {
            if (!@rename($file, "{$spool}/{$id}.{$kind}") && is_file($file)) {
                throw new ShipFailed("Cannot move {$file} to {$spool}");
            }
        }
    }

    private function spoolToOutbox(Outbox $outbox, int $now): void
    {
        $spooled = [];
        foreach (glob($this->paths->spoolDir() . '/*') ?: [] as $file) {
            $name = basename($file);
            $dot = strrpos($name, '.');
            $id = $dot === false ? '' : substr($name, 0, $dot);
            $kind = $dot === false ? '' : substr($name, $dot + 1);
            if (Outbox::isId($id) && \in_array($kind, self::KINDS, true)) {
                $spooled[$id][$kind] = $file;
            }
        }
        if ($spooled === []) {
            return;
        }
        uksort($spooled, Outbox::compare(...));

        $wait = max(array_map('intval', array_keys($spooled))) + self::WAIT_SECONDS - $now;
        if ($wait > 0) {
            ($this->sleep)(min($wait, self::WAIT_SECONDS));
        }

        foreach ($spooled as $id => $files) {
            if (isset($files['events'])) {
                (new RecentEvents($this->paths))->keep($files['events']);
            }
            $outbox->add((string) $id, $files['stats'] ?? null, $files['pages'] ?? null, $files['events'] ?? null, $this->errors);
            foreach ($files as $file) {
                if (!@unlink($file) && is_file($file)) {
                    throw new ShipFailed("Cannot delete {$file}");
                }
            }
        }
    }

    private function finish(int $now, ?string $error): int
    {
        $previous = json_decode((string) @file_get_contents($this->paths->shipStatus()), true);
        $failingSince = ($previous['result'] ?? null) === 'failed' && \is_int($previous['failing_since'] ?? null) ? $previous['failing_since'] : null;

        if ($error !== null) {
            $this->errors->increment('ship_failed');
            if ($failingSince === null) {
                $this->say("Ship failed, the data is kept for the next run: {$error}");
            }
        } elseif ($failingSince !== null) {
            $this->say('Ship is sending again, after failing since ' . gmdate('Y-m-d H:i:s', $failingSince) . ' UTC');
        }

        $status = [
            'result' => $error === null ? 'sent' : 'failed',
            'last_attempt' => $now,
            'last_success' => $error === null ? $now : ($previous['last_success'] ?? null),
            'outbox' => (new Outbox($this->paths->outboxDir()))->size(),
        ] + ($error === null ? [] : ['error' => $error, 'failing_since' => $failingSince ?? $now]);
        try {
            Files::replace($this->paths->shipStatus(), json_encode($status, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
        } catch (SyncFailed $e) {
            $this->say($e->getMessage());
        }

        return $error === null ? self::SENT : self::FAILED;
    }

    private function say(string $line): void
    {
        fwrite($this->stderr ?? STDERR, $line . "\n");
    }
}
