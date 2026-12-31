<?php

declare(strict_types=1);

namespace Brama\CrawlerCheck;

use Brama\Crawlers;
use Brama\FileStore;
use Brama\Paths;
use Brama\RedisStore;
use Brama\Rules;
use Brama\RulesError;
use Brama\StoreException;
use Brama\Sync\Files;
use Brama\Sync\SyncFailed;

/** `brama crawlers`: looks up the queued addresses and saves the results (ADR 0013). */
final class CrawlerCheck
{
    public const CHECKED = 0;
    public const FAILED = 1;
    public const RUNNING = 3;

    /** No new lookup starts after this: Magento runs Brama's jobs one after another. */
    private const BUDGET_SECONDS = 20;
    private const MAX_NAMES = 5;
    /** Google Public DNS, whose address has had a name for as long as it has existed. */
    private const KNOWN_ADDRESS = '8.8.8.8';

    private readonly Dns $dns;
    private readonly \Closure $clock;

    /**
     * @param resource|null $stderr
     * @param \Closure(): float|null $clock seconds, for the time budget
     */
    public function __construct(private readonly Paths $paths, ?Dns $dns = null, private $stderr = null, ?\Closure $clock = null)
    {
        $this->dns = $dns ?? new Dns();
        $this->clock = $clock ?? static fn (): float => hrtime(true) / 1e9;
    }

    public function run(int $now): int
    {
        // Magento's cron runs this before the shop is connected: nothing is queued then, and the
        // directory is for brama:connect to make, with its own mode.
        if (!is_dir($this->paths->dataDir)) {
            return self::CHECKED;
        }
        $lock = @fopen($this->paths->crawlersLock(), 'c');
        if ($lock === false) {
            return $this->finish($now, [], "Cannot open {$this->paths->crawlersLock()}");
        }
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            fclose($lock);

            return self::RUNNING;
        }

        $counts = ['checked' => 0, 'verified' => 0, 'unanswered' => 0];
        try {
            $error = $this->check($now, $counts);
        } catch (StoreException) {
            // Its message names the address, which crawlers.json must not: see check().
            $error = "Cannot save the results in {$this->paths->crawlersDir()}";
        } catch (\RuntimeException $e) {
            $error = $e->getMessage();
        }
        (new FileStore($this->paths->crawlersDir()))->sweep($now, dechex(intdiv($now, 60) % 16));
        $result = $this->finish($now, $counts, $error);
        flock($lock, LOCK_UN);
        fclose($lock);

        return $result;
    }

    /**
     * @param array{checked: int, verified: int, unanswered: int} $counts
     * @return string|null what is wrong, or null. It never names a visitor's address: ship sends it
     *         to Brama Cloud in the status, and a site may anonymise addresses.
     * @throws StoreException|\RuntimeException
     */
    private function check(int $now, array &$counts): ?string
    {
        $rules = Rules::load($this->paths);
        if ($rules instanceof RulesError && $rules !== RulesError::Missing) {
            throw new \RuntimeException("No rules are loaded: {$rules->value}");
        }
        $crawlers = $rules instanceof Rules
            ? Crawlers::fromRules($this->paths, $rules, RedisStore::fromRules($rules, $this->paths) ?? new FileStore($this->paths->crawlersDir()))
            : null;
        if ($crawlers !== null && !$this->dns->available()) {
            throw new \RuntimeException('PHP cannot look names up: enable dns_get_record(), which disable_functions may list');
        }

        $taken = $this->take($now, $crawlers?->checkOrdinary ?? false);
        $unanswered = [];
        $answered = false;
        if ($crawlers !== null) {
            $deadline = ($this->clock)() + self::BUDGET_SECONDS;
            $addresses = $this->addresses($taken);
            foreach ($addresses as $ip => $ordinary) {
                if (($this->clock)() >= $deadline) {
                    break;
                }
                $result = $this->verify($ip, $crawlers->suffixes, $deadline, $answered);
                if ($result['unanswered']) {
                    $unanswered[] = $ip;
                }
                if ($result['names'] !== []) {
                    $crawlers->saveVerifiedNames($ip, $result['names'], $now, $ordinary, $result['complete']);
                    ++$counts['verified'];
                } elseif ($result['complete']) {
                    $crawlers->saveNotVerified($ip);
                } else {
                    continue;
                }
                ++$counts['checked'];
            }
            $counts['unanswered'] = \count($unanswered);
            // PHP does not tell a DNS server that is down from one address's broken zone. An answer
            // to any other lookup does, and then that address must not take up every run.
            if ($unanswered !== [] && !$answered) {
                $answered = $this->dns->names(self::KNOWN_ADDRESS) !== null;
            }
            foreach ($answered ? $unanswered : [] as $ip) {
                $crawlers->putOff($ip, $addresses[$ip]);
            }
        }
        foreach ($taken as $file) {
            @unlink($file);
        }

        return $unanswered !== [] && !$answered ? 'DNS did not answer' : null;
    }

    /**
     * Moves each queue aside, so that requests append to a new one. A file that a run which stopped
     * left behind is checked first, and the queue then waits for the next run. Renewals and new
     * crawlers take turns at being first, so that slow DNS in one cannot use up every run.
     *
     * @return list<string> the files to check, in order
     */
    private function take(int $now, bool $checkOrdinary): array
    {
        $taken = [];
        $crawlers = [$this->paths->renewalQueue(), $this->paths->crawlerQueue()];
        $ordinary = $this->paths->dnsQueue();
        if (!$checkOrdinary) {
            @unlink($ordinary);
            @unlink("{$ordinary}.taken");
        }
        foreach ([
            ...(intdiv($now, 60) % 2 === 0 ? $crawlers : array_reverse($crawlers)),
            $this->paths->refusedQueue(),
            ...($checkOrdinary ? [$ordinary] : []),
        ] as $queue) {
            $file = "{$queue}.taken";
            clearstatcache();
            if (!file_exists($file) && file_exists($queue) && !@rename($queue, $file)) {
                throw new \RuntimeException("Cannot move {$queue}");
            }
            if (file_exists($file)) {
                $taken[] = $file;
            }
        }

        return $taken;
    }

    /**
     * Shuffles each queue, so that addresses with slow DNS cannot take up every run by coming first.
     *
     * @param list<string> $files
     * @return array<string, bool>
     */
    private function addresses(array $files): array
    {
        $addresses = [];
        foreach ($files as $file) {
            $ordinary = $file === $this->paths->dnsQueue() . '.taken';
            $lines = is_file($file) ? @file($file, FILE_IGNORE_NEW_LINES) : false;
            if ($lines === false) {
                throw new \RuntimeException("Cannot read {$file}");
            }
            shuffle($lines);
            foreach ($lines as $line) {
                $ip = Crawlers::address(explode(' ', $line)[1] ?? null);
                if ($ip !== null) {
                    $addresses[$ip] ??= $ordinary;
                }
            }
        }

        return $addresses;
    }

    /**
     * Both directions must match: a PTR name of the address under a listed suffix, whose own
     * addresses include it.
     *
     * @param list<string> $suffixes
     * @param bool $answered set once DNS answers a lookup
     * @return array{names: list<string>, complete: bool, unanswered: bool}
     */
    private function verify(string $ip, array $suffixes, float $deadline, bool &$answered): array
    {
        $names = $this->dns->names($ip);
        if ($names === null) {
            return ['names' => [], 'complete' => false, 'unanswered' => true];
        }
        $answered = true;

        $listed = [];
        foreach ($names as $name) {
            $name = strtolower(rtrim($name, '.'));
            foreach ($suffixes as $suffix) {
                if (str_ends_with($name, $suffix)) {
                    $listed[$name] = $name;
                }
            }
        }

        $binary = inet_pton($ip);
        $verified = [];
        $unanswered = false;
        foreach (\array_slice(array_values($listed), 0, self::MAX_NAMES) as $name) {
            if (($this->clock)() >= $deadline) {
                return ['names' => $verified, 'complete' => false, 'unanswered' => $unanswered];
            }
            $addresses = $this->dns->addresses($name, str_contains($ip, ':'));
            if ($addresses === null) {
                $unanswered = true;
                continue;
            }
            foreach ($addresses as $address) {
                if (@inet_pton($address) === $binary) {
                    $verified[] = $name;
                    break;
                }
            }
        }

        return ['names' => $verified, 'complete' => !$unanswered, 'unanswered' => $unanswered];
    }

    /** @param array<string, int> $counts */
    private function finish(int $now, array $counts, ?string $error): int
    {
        $previous = json_decode((string) @file_get_contents($this->paths->crawlersStatus()), true);
        $failed = ($previous['result'] ?? null) === 'failed';
        // Printed only when a failure starts or ends: cron mails what is printed.
        if ($error !== null && !$failed) {
            $this->say("The crawler check failed: {$error}");
        } elseif ($error === null && $failed) {
            $this->say('The crawler check works again');
        }

        $status = ['time' => $now, 'result' => $error === null ? 'checked' : 'failed'] + $counts
            + ($error === null ? [] : ['error' => $error]);
        try {
            Files::replace($this->paths->crawlersStatus(), json_encode($status, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
        } catch (SyncFailed $e) {
            $this->say($e->getMessage());
        }

        return $error === null ? self::CHECKED : self::FAILED;
    }

    private function say(string $line): void
    {
        fwrite($this->stderr ?? STDERR, $line . "\n");
    }
}
