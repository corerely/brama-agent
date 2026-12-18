<?php

declare(strict_types=1);

namespace Brama;

final class Unban
{
    public const USAGE = 64;

    public const UNREACHABLE = 2;

    /**
     * @param resource $out
     * @param resource $err
     */
    public static function run(Paths $paths, string $argument, bool $phpFpmHasApcu, $out, $err): int
    {
        $binary = @inet_pton($argument);
        if ($binary === false) {
            fwrite($err, "Usage: brama unban <ip>\n");

            return self::USAGE;
        }
        $ip = (string) inet_ntop($binary);

        // The store php-fpm uses is the one the rules name, compiled from local settings.
        $rules = Rules::load($paths);
        if ($rules instanceof RulesError) {
            fwrite($err, "No rules are loaded ({$rules->value}), so the agent is off and the store is unknown. `brama status` shows why.\n");

            return 1;
        }

        $store = RedisStore::fromRules($rules, $paths);
        if ($store === null && $phpFpmHasApcu) {
            fwrite($err, "php-fpm keeps bans in APCu, which the command line cannot reach. Add {$ip} to the site's whitelist in Brama Cloud: the whitelist is checked before bans, and it reaches the agent with the next sync. Remove it once the ban has expired, or restart php-fpm, which empties APCu.\n");

            return self::UNREACHABLE;
        }
        $store ??= new FileStore($paths->countersDir());

        try {
            $removed = Ban::remove($ip, $store);
        } catch (StoreException $e) {
            fwrite($err, "The {$store->name()} store failed: {$e->getMessage()}\n");

            return 1;
        }

        fwrite($out, match (\count($removed)) {
            0 => "{$ip} was not banned.\n",
            2 => "{$ip} is unbanned: its block-mode and detect-mode bans are lifted.\n",
            default => "{$ip} is unbanned: its {$removed[0]->value}-mode ban is lifted.\n",
        });

        return 0;
    }
}
