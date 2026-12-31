<?php

declare(strict_types=1);

namespace Brama\Sync;

use Brama\Ban;
use Brama\ErrorCounter;
use Brama\FileStore;
use Brama\Firewall;
use Brama\LocalSettings;
use Brama\Paths;
use Brama\RealIp;
use Brama\RedisStore;
use Brama\Rules;
use Brama\RulesError;
use Brama\SecurityMode;
use Brama\SelfCheck\SelfCheck;

final class Sync
{
    public const APPLIED = 0;
    public const FAILED = 1;
    public const RUNNING = 3;

    private const OLD_VERSIONS = 2;
    /** opcache compiles a file changed in the last opcache.file_update_protection seconds on every request (A1.11). */
    private const BACKDATE_SECONDS = 60;
    private const INVALID_SHOWN = 20;
    private const SELF_CHECK_SHIP_LOCK_SECONDS = 10;
    private const ETAG = '/^[\x21-\x7E]{1,200}$/D';

    private readonly Download $download;
    private readonly Databases $databases;

    /**
     * @param \Closure(): LocalSettings $localSettings called once a run holds the lock; a
     *        \RuntimeException it throws fails the run. bin/brama passes LocalSettings::localEnv()
     * @param array<string, string> $trustedKeys raw Ed25519 public keys by key ID; bin/brama
     *        passes Bundle::builtInKeys()
     * @param resource|null $stderr
     * @param string|null $caFile a CA file to trust instead of the system's, for the tests' stub
     */
    public function __construct(
        private readonly Paths $paths,
        private readonly \Closure $localSettings,
        private readonly ErrorCounter $errors,
        private readonly array $trustedKeys,
        private $stderr = null,
        ?string $caFile = null,
    ) {
        $this->download = new Download($caFile);
        $this->databases = new Databases($paths, $this->download, $errors);
    }

    public function run(int $now): int
    {
        $lock = @fopen($this->paths->syncLock(), 'c');
        if ($lock === false) {
            return $this->fail($now, "Cannot open {$this->paths->syncLock()}");
        }
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            fclose($lock);
            $this->say('Another sync is running');

            return self::RUNNING;
        }

        try {
            $result = $this->sync($now);
        } catch (SyncFailed $e) {
            $result = $this->fail($now, $e->getMessage());
        }
        (new FileStore($this->paths->countersDir()))->sweep($now);
        flock($lock, LOCK_UN);
        fclose($lock);

        return $result;
    }

    /**
     * Fetches a bundle and, if it is accepted and compiles, installs its rules and stores it.
     * Otherwise compiles the rules from the stored bundle and the local settings whatever the
     * fetch gave, so that a local change takes effect while Brama Cloud is down or serves a
     * policy that does not compile. Local settings that cannot be read stop both, and leave the
     * rules as they are.
     */
    private function sync(int $now): int
    {
        try {
            $local = ($this->localSettings)();
        } catch (\RuntimeException $e) {
            throw new SyncFailed($e->getMessage());
        }

        $fetchError = null;
        $result = 'applied';
        try {
            [$result, $fetched, $etag] = $this->fetch($local, $now);
            if ($fetched !== null) {
                $this->apply($fetched, $local, $now, $result, function () use ($fetched, $etag): void {
                    $this->store($fetched, $etag);
                });

                return self::APPLIED;
            }
        } catch (SyncFailed $e) {
            $fetchError = $e->getMessage();
        }

        try {
            $bundle = $this->stored();
            if ($bundle === null) {
                if ($result === 'no_bundle' && $fetchError === null) {
                    $this->writeStatus(['result' => 'no_bundle', 'last_attempt' => $now, 'last_success' => $now] + $this->previousStatus());

                    return self::APPLIED;
                }
                throw new SyncFailed("There is no stored bundle {$this->paths->bundle()}");
            }
            if (\is_string($bundle)) {
                throw new SyncFailed("The stored bundle {$this->paths->bundle()} is refused: {$bundle}");
            }
            $this->apply($bundle, $local, $now, $fetchError === null ? $result : null);
        } catch (SyncFailed $e) {
            throw new SyncFailed($fetchError === null ? $e->getMessage() : "{$fetchError}; {$e->getMessage()}");
        }

        return $fetchError === null ? self::APPLIED : $this->fail($now, $fetchError);
    }

    /**
     * @return array{string, ?Bundle, ?string} the result (applied, or no_bundle when Brama Cloud
     *         has none for the site yet), the accepted new bundle if one came, and its ETag
     * @throws SyncFailed
     */
    private function fetch(LocalSettings $local, int $now): array
    {
        $stored = $this->stored();
        // The ETag only with a stored bundle that still verifies, or a 304 would keep a broken one.
        $etag = $stored instanceof Bundle ? @file_get_contents($this->paths->bundleEtag()) : null;
        $etag = \is_string($etag) && preg_match(self::ETAG, trim($etag)) === 1 ? trim($etag) : null;

        [$status, $body, $received] = $this->download->bundle($local, $etag);
        if ($status === 304) {
            return ['applied', null, null];
        }
        if ($status === 404) {
            return ['no_bundle', null, null];
        }
        if ($status === 401) {
            throw new SyncFailed('Brama Cloud refused the site key (401); check SITE_KEY');
        }
        if ($status !== 200) {
            throw new SyncFailed("GET /v1/bundle answered {$status}");
        }

        $bundle = Bundle::verify($body, $this->trustedKeys);
        // A stored bundle that no longer verifies cannot hold sync back, but what sync.json
        // records of the bundle last compiled still keeps an older or different one out.
        [$issuedAt, $sha256] = match (true) {
            $stored instanceof Bundle => [$stored->issuedAt, $stored->payloadSha256()],
            $stored === null => [null, null],
            default => $this->recorded(),
        };
        $refusal = $bundle->refusal($issuedAt, $sha256, $now);
        if ($refusal !== null) {
            throw new SyncFailed($refusal);
        }

        return ['applied', $bundle, $received !== null && preg_match(self::ETAG, $received) === 1 ? $received : null];
    }

    /**
     * The issued_at and payload hash of the bundle the rules were last compiled from, as sync.json
     * records them.
     *
     * @return array{?int, ?string}
     */
    private function recorded(): array
    {
        $bundle = $this->previousStatus()['bundle'] ?? null;
        $bundle = \is_array($bundle) ? $bundle : [];
        $issuedAt = $bundle['issued_at'] ?? null;
        $sha256 = $bundle['payload_sha256'] ?? null;

        return [
            \is_int($issuedAt) ? $issuedAt : null,
            \is_string($sha256) && preg_match('/^[0-9a-f]{64}$/', $sha256) === 1 ? $sha256 : null,
        ];
    }

    /** @throws SyncFailed */
    private function store(Bundle $bundle, ?string $etag): void
    {
        Files::replace($this->paths->bundle(), $bundle->envelope, 0o640);
        if ($etag !== null) {
            Files::replace($this->paths->bundleEtag(), $etag . "\n", 0o640);
        } else {
            @unlink($this->paths->bundleEtag());
        }
    }

    /**
     * The stored bundle, verified again, but with no check of expires_at: a stale policy is
     * still enforced.
     *
     * @return Bundle|string|null the bundle, why it is refused, or null if none is stored
     */
    private function stored(): Bundle|string|null
    {
        clearstatcache(true, $this->paths->bundle());
        if (!is_file($this->paths->bundle())) {
            return null;
        }
        $envelope = @file_get_contents($this->paths->bundle());
        if ($envelope === false) {
            return 'it cannot be read';
        }
        try {
            return Bundle::verify($envelope, $this->trustedKeys);
        } catch (SyncFailed $e) {
            return $e->getMessage();
        }
    }

    /**
     * @param string|null $result null when the fetch failed, which fail() then records
     * @param (\Closure(): void)|null $installed runs once the rules are installed, before the status is written
     */
    private function apply(Bundle $bundle, LocalSettings $local, int $now, ?string $result, ?\Closure $installed = null): void
    {
        $settings = $bundle->settings;
        // Cloud before 0.4 defaulted to AS32934. From 0.4 onwards it signs a database map even when empty.
        if (!$bundle->hasDatabases && ($settings['WHITELIST_ASN'] ?? null) === '32934') {
            unset($settings['WHITELIST_ASN']);
        }
        $mapping = Mapping::fromConfig($settings);
        $previous = Rules::load($this->paths);
        $compiled = $mapping->compile($bundle->lists, $previous instanceof Rules ? $previous->mode : SecurityMode::Detect);
        $sections = $compiled['sections'];
        $databases = $this->databases->install(
            $bundle->databases,
            $previous instanceof Rules ? $previous->section('databases') ?? [] : [],
            $local,
            $result !== null,
        );
        if ($databases !== []) {
            $sections['databases'] = $databases;
        }
        if (array_column($sections['antibot']['rules'] ?? [], 'threshold') !== [] || isset($sections['antibot']['automatic'])) {
            $sections['antibot']['counter_scope'] = hash('sha256', "antibot-counter\0" . ($bundle->challengeSessionKey ?? $local->siteKey));
        }
        $auth = BasicAuthSettings::compile($mapping->settings(), $bundle->basicAuthUsers);
        if ($auth !== null) {
            $sections['basic_auth'] = $auth;
        }
        $session = ChallengeSessionSettings::compile($mapping->settings(), $bundle->challengeSessionKey);
        if ($session !== null) {
            $sections['challenge_session'] = $session;
        }
        $presentation = ChallengePresentationSettings::compile($mapping->settings());
        if ($presentation !== null) {
            $sections['challenge_presentation'] = $presentation;
        }
        // No section without unbans, so such a bundle compiles to the same rules as before ADR 0008.
        $unbans = Ban::compileUnbans($bundle->unbans);
        if ($unbans !== []) {
            $sections['unbans'] = $unbans;
        }
        $previousUnbans = $previous instanceof Rules ? $previous->section('challenge_unbans') : null;
        $scope = hash('sha256', $local->siteKey);
        if (($previousUnbans['scope'] ?? null) !== $scope) {
            $previousUnbans = null;
        }
        $countWindow = max($sections['challenge_ban']['count_time'] ?? 0, $previousUnbans['window'] ?? 0);
        if ($countWindow > 0) {
            // Bundles keep their ban retention. Keep the cutoff locally while a pre-unban
            // answer may still be in a counting window, including after the ban itself expires.
            $times = $previousUnbans['times'] ?? [];
            foreach ($unbans as $ip => $time) {
                $times[$ip] = max($time, $times[$ip] ?? 0);
            }
            $times = array_filter($times, static fn (int $time): bool => $time > $now - $countWindow);
            ksort($times, SORT_STRING);
            $sections['challenge_unbans'] = ['scope' => $scope, 'window' => $countWindow, 'times' => $times];
        }
        [$version, $changed] = $this->install($sections + $local->sections(), $now);
        if ($installed !== null) {
            $installed();
        }
        $this->prune($version);
        $this->databases->prune();

        $previous = $this->previousStatus();
        $this->writeStatus(($result === null ? array_intersect_key($previous, ['last_success' => true]) : ['result' => $result, 'last_attempt' => $now, 'last_success' => $now]) + [
            'version' => $version,
            'version_since' => $changed || ($previous['version'] ?? null) !== $version ? $now : ($previous['version_since'] ?? $now),
            'bundle' => ['version' => $bundle->version, 'issued_at' => $bundle->issuedAt, 'expires_at' => $bundle->expiresAt, 'payload_sha256' => $bundle->payloadSha256()],
            'invalid' => $this->invalidSummary($compiled['invalid'], $changed),
            'ignored' => $this->ignored($mapping->ignored(), $previous['ignored'] ?? null),
        ]);
        if ($changed) {
            $this->selfCheck($local, $now);
        }
    }

    private function selfCheck(LocalSettings $local, int $now): void
    {
        if ($local->selfCheckUrls === [] || is_file($this->paths->killSwitch())) {
            return;
        }
        try {
            (new SelfCheck($this->paths, static fn (): LocalSettings => $local, $this->stderr, null, self::SELF_CHECK_SHIP_LOCK_SECONDS))->run($now, 'sync');
        } catch (\Throwable $e) {
            $this->say("Self-check failed: {$e->getMessage()}");
        }
    }

    /**
     * Writes the version unless a good copy is already on disk, and switches rules/current to it.
     * A file is touched only when it is written or becomes current again: with
     * opcache.validate_timestamps=1, a new modification time makes opcache compile the file again
     * and count its old copy as wasted memory.
     *
     * @param array<string, mixed> $sections
     * @return array{string, bool} the version, and whether current changed
     */
    private function install(array $sections, int $now): array
    {
        $unnamed = ['schema' => Rules::SCHEMA] + $sections;
        $version = substr(hash('sha256', var_export($unnamed, true)), 0, 32);
        $file = $this->paths->rulesDir() . '/' . Rules::fileName($version);

        $written = !is_file($file) || $this->loadError($version) !== null;
        if ($written) {
            $data = ['schema' => Rules::SCHEMA, 'version' => $version] + $sections;
            // Not readable by others: the rules may hold the Redis password and the challenge session key.
            Files::replace($file, "<?php\n\n// Written by brama sync.\n\nreturn " . var_export($data, true) . ";\n", 0o640);
            @touch($file, $now - self::BACKDATE_SECONDS);
            $error = $this->loadError($version);
            if ($error !== null) {
                @unlink($file);
                throw new SyncFailed("The compiled rules do not load: {$error}");
            }
        }

        $current = @file_get_contents($this->paths->currentRules());
        if (\is_string($current) && rtrim($current, "\r\n") === Rules::fileName($version)) {
            return [$version, false];
        }
        if (!$written) {
            @touch($file, $now - self::BACKDATE_SECONDS);
        }
        Files::replace($this->paths->currentRules(), Rules::fileName($version) . "\n");

        return [$version, true];
    }

    private function loadError(string $version): ?string
    {
        $rules = Rules::loadVersion($this->paths, $version);
        if ($rules instanceof RulesError) {
            return $rules->value;
        }
        try {
            Firewall::fromRules($rules, new FileStore($this->paths->countersDir()));
            RealIp::fromSection($rules->section('real_ip'));
            RedisStore::fromSection($rules->section('redis'), null);
        } catch (\Throwable $e) {
            return $e->getMessage();
        }

        return null;
    }

    private function prune(string $version): void
    {
        $old = [];
        foreach (glob($this->paths->rulesDir() . '/rules-*.php') ?: [] as $file) {
            if (basename($file) !== Rules::fileName($version)) {
                $old[$file] = (int) @filemtime($file);
            }
        }
        arsort($old);
        foreach (\array_slice(array_keys($old), self::OLD_VERSIONS) as $file) {
            @unlink($file);
        }
    }

    private function fail(int $now, string $error): int
    {
        $this->say("Sync failed, the rules are unchanged: {$error}");
        $this->errors->increment('sync_failed');
        try {
            $this->writeStatus(['result' => 'failed', 'error' => $error, 'last_attempt' => $now] + $this->previousStatus());
        } catch (SyncFailed $e) {
            $this->say($e->getMessage());
        }

        return self::FAILED;
    }

    /** @return array<string, mixed> */
    private function previousStatus(): array
    {
        $status = json_decode((string) @file_get_contents($this->paths->syncStatus()), true);
        if (!\is_array($status)) {
            return [];
        }
        unset($status['result'], $status['error'], $status['last_attempt']);

        return $status;
    }

    /** @param array<string, mixed> $status */
    private function writeStatus(array $status): void
    {
        Files::replace($this->paths->syncStatus(), json_encode($status, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
    }

    /**
     * @param array<string, array<string, list<string>>> $invalid
     * @return array<string, array<string, array{count: int, entries: list<string>}>>
     */
    private function invalidSummary(array $invalid, bool $print): array
    {
        $summary = [];
        foreach ($invalid as $section => $kinds) {
            foreach ($kinds as $kind => $entries) {
                $summary[$section][$kind] = ['count' => \count($entries), 'entries' => \array_slice($entries, 0, self::INVALID_SHOWN)];
                if ($print) {
                    $this->say(\count($entries) . " invalid {$section} {$kind} entries left out, such as " . $entries[0]);
                }
            }
        }

        return $summary;
    }

    /**
     * @param list<string> $keys
     * @return list<string>
     */
    private function ignored(array $keys, mixed $previous): array
    {
        if ($keys !== [] && $keys !== $previous) {
            $this->say('Settings the agent does not apply yet: ' . implode(', ', $keys));
        }

        return $keys;
    }

    private function say(string $line): void
    {
        fwrite($this->stderr ?? STDERR, $line . "\n");
    }
}
