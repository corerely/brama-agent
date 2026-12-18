<?php

declare(strict_types=1);

namespace Brama;

final class CounterStores
{
    public static function choose(?RedisStore $redis, Paths $paths, ErrorCounter $errors): CounterStore
    {
        if ($redis !== null) {
            return $redis;
        }
        if (!ApcuStore::isUsable()) {
            return new FileStore($paths->countersDir());
        }

        ApcuStore::countIfEmptied($errors);

        return new ApcuStore();
    }

    /**
     * Whether php-fpm, run with this php.ini, has APCu. Not ApcuStore::isUsable: apcu_enabled()
     * is false on the command line unless apc.enable_cli is on, whatever php-fpm has.
     */
    public static function phpFpmHasApcu(): bool
    {
        return \extension_loaded('apcu') && filter_var(\ini_get('apc.enabled'), FILTER_VALIDATE_BOOLEAN);
    }

    public static function errors(Paths $paths): ErrorCounter
    {
        return new StoreErrorCounter(new FileStore($paths->errorsDir(), wait: false));
    }
}
