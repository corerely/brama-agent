<?php

declare(strict_types=1);

namespace Brama;

final class Paths
{
    public const DATA_DIR_INI = 'brama.data_dir';

    public const PACKAGE = 'corerely/brama-agent';

    public function __construct(public readonly string $dataDir)
    {
    }

    /**
     * Reads brama.data_dir from php.ini. Without it, an agent installed as the Composer package
     * uses var/brama in the directory that holds vendor/, because Composer deletes the package's
     * own directory when it reinstalls it; any other copy uses var/ next to prepend.php.
     *
     * get_cfg_var sees php.ini and its conf.d drop-ins, which is how the Docker install sets it.
     * It does not see php_value in an FPM pool or .user.ini. The package is recognised by its
     * path alone, so that the request path reads no file for it. __DIR__ resolves symlinks, so a
     * package Composer symlinked from a path repository is not recognised.
     */
    public static function fromIni(string $agentDir): self
    {
        $configured = get_cfg_var(self::DATA_DIR_INI);

        if (\is_string($configured) && $configured !== '') {
            return new self(rtrim($configured, '/'));
        }

        if (self::isPackage($agentDir)) {
            return new self(\dirname($agentDir, 3) . '/var/brama');
        }

        return new self($agentDir . '/var');
    }

    /** Whether the agent at this directory is the Composer package, in vendor/corerely/brama-agent. */
    public static function isPackage(string $agentDir): bool
    {
        return basename(\dirname($agentDir)) . '/' . basename($agentDir) === self::PACKAGE;
    }

    public function killSwitch(): string
    {
        return $this->dataDir . '/disabled';
    }

    public function rulesDir(): string
    {
        return $this->dataDir . '/rules';
    }

    public function currentRules(): string
    {
        return $this->rulesDir() . '/current';
    }

    public function databasesDir(): string
    {
        return $this->dataDir . '/databases';
    }

    public function database(string $sha256): string
    {
        return $this->databasesDir() . "/{$sha256}.brg";
    }

    public function redisDown(): string
    {
        return $this->dataDir . '/redis-down';
    }

    public function countersDir(): string
    {
        return $this->dataDir . '/counters';
    }

    public function eventLog(): string
    {
        return $this->dataDir . '/events.log';
    }

    /** The last events ship sent, kept for a wrapper to show (Ship\RecentEvents). */
    public function recentEvents(): string
    {
        return $this->dataDir . '/recent-events.log';
    }

    public function statsLog(): string
    {
        return $this->dataDir . '/stats.log';
    }

    public function pageLoadsLog(): string
    {
        return $this->dataDir . '/page-loads.log';
    }

    public function errorsDir(): string
    {
        return $this->dataDir . '/errors';
    }

    public function localSettings(): string
    {
        return $this->dataDir . '/local.env';
    }

    public function bundle(): string
    {
        return $this->dataDir . '/bundle.json';
    }

    public function bundleEtag(): string
    {
        return $this->dataDir . '/bundle.etag';
    }

    public function syncLock(): string
    {
        return $this->dataDir . '/sync.lock';
    }

    public function syncStatus(): string
    {
        return $this->dataDir . '/sync.json';
    }

    public function shipLock(): string
    {
        return $this->dataDir . '/ship.lock';
    }

    public function shipStatus(): string
    {
        return $this->dataDir . '/ship.json';
    }

    public function spoolDir(): string
    {
        return $this->dataDir . '/ship/spool';
    }

    public function outboxDir(): string
    {
        return $this->dataDir . '/ship/outbox';
    }

    public function agentId(): string
    {
        return $this->dataDir . '/agent-id';
    }

    public function crawlersDir(): string
    {
        return $this->dataDir . '/crawlers';
    }

    /** Verified addresses whose result is due for renewal, waiting for `brama crawlers`. */
    public function renewalQueue(): string
    {
        return $this->dataDir . '/crawlers-renewals.queue';
    }

    /** Addresses whose user agent looks like a crawler's, waiting for `brama crawlers`. */
    public function crawlerQueue(): string
    {
        return $this->dataDir . '/crawlers-bots.queue';
    }

    /** Other addresses a check refused, waiting for `brama crawlers`. */
    public function refusedQueue(): string
    {
        return $this->dataDir . '/crawlers-refused.queue';
    }

    /** New addresses to check against the DNS blacklist. */
    public function dnsQueue(): string
    {
        return $this->dataDir . '/dns-blacklist.queue';
    }

    public function crawlersLock(): string
    {
        return $this->dataDir . '/crawlers.lock';
    }

    public function crawlersStatus(): string
    {
        return $this->dataDir . '/crawlers.json';
    }

    public function selfCheckLock(): string
    {
        return $this->dataDir . '/self-check.lock';
    }

    public function selfCheckStatus(): string
    {
        return $this->dataDir . '/self-check.json';
    }
}
