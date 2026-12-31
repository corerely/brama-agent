<?php

declare(strict_types=1);

// Brama\Guard already declared means another copy of the agent ran first, for example
// both the php.ini prepend and the Composer autoload entry. Declaring it twice is a
// fatal error no guard can catch.
if (PHP_SAPI === 'cli' || class_exists(\Brama\Guard::class, false)) {
    return;
}

(static function (): void {
    // Loading the guard is the only step outside it. @ keeps a missing file's warning
    // out of the page; the catch covers a parse error.
    try {
        if ((@include __DIR__ . '/src/Guard.php') === false) {
            return;
        }
    } catch (\Throwable) {
        return;
    }

    // True once the block page is sent. exit comes after Guard::run has returned, because exit
    // skips finally blocks and would leave Guard's error handler swallowing every warning.
    $blocked = \Brama\Guard::run(static function (): bool {
        include __DIR__ . '/src/Autoloader.php';
        \Brama\Autoloader::register(__DIR__ . '/src');
        $paths = \Brama\Paths::fromIni(__DIR__);
        $errors = \Brama\CounterStores::errors($paths);
        $agent = \Brama\Guard::run(
            static fn () => \Brama\Agent::run($paths, $errors, null, $_SERVER, $_POST ?? [], $_COOKIE ?? []),
            static fn () => $errors->increment('agent_failed'),
        );
        if (!$agent instanceof \Brama\Agent) {
            return false;
        }

        $agent->watchResponseHeaders();

        // Registered before the application runs, so it runs before the application's own
        // shutdown functions: one of them calling exit would stop every later one. A status
        // the application sets in its own shutdown function is therefore not seen. It also runs
        // after the block page, so the event records the block's status.
        register_shutdown_function(static fn () => \Brama\Guard::run(
            static fn () => $agent->afterResponse((int) http_response_code()),
            static fn () => $errors->increment('agent_failed'),
        ));

        if ($agent->sendPreflight() || $agent->sendChallenge()) {
            return true;
        }

        $page = \Brama\Guard::run(
            static fn () => $agent->blockPage(),
            static fn () => $errors->increment('agent_failed'),
        );
        if (!$page instanceof \Brama\BlockPage) {
            return $agent->sendRedirect();
        }
        if (!$agent->sendBlockPage($page)) {
            $errors->increment('block_failed');

            return false;
        }

        return true;
    });

    if ($blocked === true) {
        exit;
    }
})();
