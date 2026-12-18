<?php

declare(strict_types=1);

namespace Brama;

/**
 * Runs agent code so that nothing it does can stop the request.
 *
 * Throwables are caught. Warnings and notices are swallowed while the body runs, because
 * with display_errors on they would be printed before the application sends its headers.
 * Fatal errors such as memory exhaustion cannot be caught by any PHP code.
 */
final class Guard
{
    /**
     * @template T
     * @param callable(): T $body
     * @param (callable(\Throwable): void)|null $onFailure
     * @return T|null
     */
    public static function run(callable $body, ?callable $onFailure = null): mixed
    {
        set_error_handler(static fn (): bool => true);

        try {
            return $body();
        } catch (\Throwable $e) {
            if ($onFailure !== null) {
                try {
                    $onFailure($e);
                } catch (\Throwable) {
                }
            }

            return null;
        } finally {
            restore_error_handler();
        }
    }
}
