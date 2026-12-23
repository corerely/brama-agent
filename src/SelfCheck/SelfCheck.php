<?php

declare(strict_types=1);

namespace Brama\SelfCheck;

use Brama\LineLog;
use Brama\LocalSettings;
use Brama\Paths;
use Brama\Sync\Files;
use Brama\Sync\SyncFailed;

final class SelfCheck
{
    public const RUNNING = 3;

    /** Between a failed request and its retry: past the window of BunkerWeb's default 2r/s. */
    public const RETRY_SECONDS = 2;

    public const SHIP_LOCK_SECONDS = 60;

    private readonly \Closure $sleep;

    /**
     * @param \Closure(): LocalSettings $localSettings called once a check holds the lock; a
     *        \RuntimeException it throws means the shop is not checked
     * @param resource|null $stderr
     * @param \Closure(int): void|null $sleep
     */
    public function __construct(
        private readonly Paths $paths,
        private readonly \Closure $localSettings,
        private $stderr = null,
        ?\Closure $sleep = null,
        private readonly float $shipLockSeconds = self::SHIP_LOCK_SECONDS,
    ) {
        $this->sleep = $sleep ?? static function (int $seconds): void {
            sleep($seconds);
        };
    }

    public function run(int $now, string $trigger = 'manual'): int
    {
        // Read-only when it cannot be opened for writing, as when a check run as root created it:
        // flock needs no write access, and sync's checks must not stop at a root-owned file.
        $lock = @fopen($this->paths->selfCheckLock(), 'c') ?: @fopen($this->paths->selfCheckLock(), 'r');
        if ($lock === false) {
            $this->say("Self-check not run: cannot open {$this->paths->selfCheckLock()}");

            return Result::NotChecked->exitCode();
        }
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            fclose($lock);
            $this->say('Another self-check is running');

            return self::RUNNING;
        }

        try {
            return $this->check($now, $trigger)->exitCode();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private function check(int $now, string $trigger): Result
    {
        if (is_file($this->paths->killSwitch())) {
            $this->say("Self-check not run: the kill switch {$this->paths->killSwitch()} is on. Delete it, then run the check again");

            return Result::NotChecked;
        }

        $answers = [];
        $without = [];
        $agentRan = null;
        try {
            if (!\function_exists('curl_init')) {
                throw new NotChecked('The curl extension is not loaded');
            }
            $config = Config::load($this->localSettings);
            $probe = new Probe($config->connectTo);
            [$answers, $agentRan] = $this->withAgent($probe, $config->urls);
            if (is_file($this->paths->killSwitch())) {
                throw new NotChecked("The kill switch {$this->paths->killSwitch()} was turned on during the check, and is left on");
            }
            [$result, $message, $without] = $this->judge($probe, $answers, $agentRan);
        } catch (NotChecked $e) {
            [$result, $message] = [Result::NotChecked, $e->getMessage()];
        }

        $urls = [];
        foreach ($answers as $url => $answer) {
            $urls[] = ['url' => $url, 'with_agent' => $answer->toArray()] + (isset($without[$url]) ? ['without_agent' => $without[$url]->toArray()] : []);
        }
        $this->write([
            'result' => $result->value,
            'checked_at' => $now,
            'trigger' => $trigger,
            'rules' => $this->currentRules(),
            'message' => $message,
            'agent_ran' => $agentRan,
            'urls' => $urls,
        ]);
        if ($result !== Result::Passed) {
            $this->say("Self-check: {$message}");
        }

        return $result;
    }

    /**
     * @param list<string> $urls
     * @return array{array<string, Answer>, bool|null}
     */
    private function withAgent(Probe $probe, array $urls): array
    {
        $ship = $this->holdShipLock();
        try {
            $before = $this->statsSize();
            $answers = [];
            foreach ($urls as $url) {
                $answer = $probe->get($url);
                if (!$answer->passed()) {
                    ($this->sleep)(self::RETRY_SECONDS);
                    $answer = $probe->get($url);
                }
                $answers[$url] = $answer;
            }
            $after = $this->statsSize();
        } finally {
            if (\is_resource($ship)) {
                flock($ship, LOCK_UN);
                fclose($ship);
            }
        }

        $agentRan = $ship === false || $before >= LineLog::CAP || $after < $before ? null : $after > $before;

        return [$answers, $agentRan];
    }

    /**
     * @param array<string, Answer> $answers
     * @return array{Result, string, array<string, Answer>}
     */
    private function judge(Probe $probe, array $answers, ?bool $agentRan): array
    {
        $failed = array_filter($answers, static fn (Answer $answer): bool => !$answer->passed());
        if ($failed === []) {
            return $agentRan === false
                ? [Result::AgentNotRunning, "Every URL answered, but stats.log did not grow, so the agent did not run for the check's requests: it is not loaded, it is off (see brama status), or it stopped before it counted them, as on a fatal error with display_errors on", []]
                : [Result::Passed, 'Every URL answered' . ($agentRan === null ? "; whether the agent ran was not checked, because ship held ship.lock or stats.log was full" : ''), []];
        }

        $switch = $this->paths->killSwitch();
        $created = @fopen($switch, 'x');
        if ($created === false) {
            throw new NotChecked(self::compare($failed, []) . (is_file($switch)
                ? ", and the kill switch {$switch} was turned on during the check, and is left on"
                : ", and the kill switch {$switch} cannot be written, so the agent is still on"));
        }
        fclose($created);
        $without = [];
        foreach ($failed as $url => $answer) {
            $without[$url] = $probe->get($url);
        }

        if (array_filter($without, static fn (Answer $answer): bool => $answer->passed()) !== []) {
            return [Result::AgentDisabled, 'The kill switch ' . $switch . ' is on, because ' . self::compare($failed, $without) . '. Delete it once the cause is fixed, then run brama self-check again', $without];
        }
        $off = @unlink($switch) || !is_file($switch);

        return [Result::ShopFailing, self::compare($failed, $without) . ': the shop fails without the agent too, so ' . ($off ? 'the kill switch is off again' : "the kill switch {$switch} is on, and could not be deleted"), $without];
    }

    /**
     * @param array<string, Answer> $failed
     * @param array<string, Answer> $without
     */
    private static function compare(array $failed, array $without): string
    {
        $lines = [];
        foreach ($failed as $url => $answer) {
            $lines[] = "{$url} answered {$answer->describe()} with the agent" . (isset($without[$url]) ? " and {$without[$url]->describe()} without it" : '');
        }

        return implode('; ', $lines);
    }

    /** @return resource|false|null */
    private function holdShipLock()
    {
        $lock = @fopen($this->paths->shipLock(), 'r');
        if ($lock === false) {
            return null;
        }
        $deadline = microtime(true) + $this->shipLockSeconds;
        while (!flock($lock, LOCK_EX | LOCK_NB)) {
            if (microtime(true) >= $deadline) {
                fclose($lock);

                return false;
            }
            usleep(100_000);
        }

        return $lock;
    }

    private function statsSize(): int
    {
        clearstatcache(true, $this->paths->statsLog());

        return (int) @filesize($this->paths->statsLog());
    }

    private function currentRules(): ?string
    {
        $name = @file_get_contents($this->paths->currentRules(), false, null, 0, 128);

        return \is_string($name) && rtrim($name, "\r\n") !== '' ? rtrim($name, "\r\n") : null;
    }

    /** @param array<string, mixed> $report */
    private function write(array $report): void
    {
        try {
            Files::replace($this->paths->selfCheckStatus(), json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
        } catch (SyncFailed $e) {
            $this->say($e->getMessage());
        }
    }

    private function say(string $line): void
    {
        fwrite($this->stderr ?? STDERR, $line . "\n");
    }
}
