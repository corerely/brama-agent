<?php

declare(strict_types=1);

namespace Brama\Sync;

use Brama\ErrorCounter;
use Brama\GeoDatabase;
use Brama\LocalSettings;
use Brama\Paths;
use Brama\Rules;

final class Databases
{
    public function __construct(
        private readonly Paths $paths,
        private readonly Download $download,
        private readonly ErrorCounter $errors,
    ) {
    }

    /**
     * @param array<mixed> $wanted
     * @param array<mixed> $previous
     * @return array<string, array{sha256: string, size: int, month: string}>
     */
    public function install(array $wanted, array $previous, LocalSettings $local, bool $online): array
    {
        $entries = [];
        foreach (GeoDatabase::KINDS as $kind => $_) {
            if (!array_key_exists($kind, $wanted)) {
                continue;
            }
            $entry = GeoDatabase::manifest($wanted[$kind]);
            try {
                if ($entry === null) {
                    throw new SyncFailed("Invalid {$kind} database manifest");
                }
                $available = $this->available($entry, $kind);
                if ($available || $online) {
                    if (!$available) {
                        $this->fetch($entry, $kind, $local);
                    }
                    $entries[$kind] = $entry;
                    continue;
                }
            } catch (SyncFailed) {
                $this->errors->increment('sync_database_failed');
            }

            $fallback = GeoDatabase::manifest($previous[$kind] ?? null);
            if ($fallback !== null && $this->available($fallback, $kind)) {
                $entries[$kind] = $fallback;
            }
        }

        return $entries;
    }

    /** @param array{sha256: string, size: int, month: string} $entry */
    private function available(array $entry, string $kind): bool
    {
        $file = $this->paths->database($entry['sha256']);
        clearstatcache(true, $file);

        if (@filesize($file) !== $entry['size']) {
            return false;
        }
        $header = @file_get_contents($file, false, null, 0, GeoDatabase::HEADER_BYTES);

        return $header !== false && GeoDatabase::header($header, $kind, $entry['size']) !== null
            && @hash_file('sha256', $file) === $entry['sha256'];
    }

    /** @param array{sha256: string, size: int, month: string} $entry */
    private function fetch(array $entry, string $kind, LocalSettings $local): void
    {
        $body = $this->download->database($local, $entry['sha256'], $entry['size']);
        if (\strlen($body) !== $entry['size'] || hash('sha256', $body) !== $entry['sha256']
            || GeoDatabase::header(substr($body, 0, GeoDatabase::HEADER_BYTES), $kind, $entry['size']) === null) {
            throw new SyncFailed("Invalid {$kind} database");
        }
        Files::replace($this->paths->database($entry['sha256']), $body, 0o640);
    }

    public function prune(): void
    {
        $files = glob($this->paths->databasesDir() . '/*.brg') ?: [];
        if ($files === []) {
            return;
        }

        $keep = [];
        foreach (glob($this->paths->rulesDir() . '/rules-*.php') ?: [] as $file) {
            $rules = Rules::loadVersion($this->paths, substr(basename($file), 6, -4));
            if (!$rules instanceof Rules) {
                continue;
            }
            foreach ($rules->section('databases') ?? [] as $entry) {
                $manifest = GeoDatabase::manifest($entry);
                if ($manifest !== null) {
                    $keep[$this->paths->database($manifest['sha256'])] = true;
                }
            }
        }
        foreach ($files as $file) {
            if (!isset($keep[$file]) && preg_match('/^[a-f0-9]{64}\.brg$/D', basename($file)) === 1) {
                @unlink($file);
            }
        }
    }
}
