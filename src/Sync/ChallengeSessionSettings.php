<?php

declare(strict_types=1);

namespace Brama\Sync;

use Brama\Duration;

final class ChallengeSessionSettings
{
    private const DURATIONS = [
        'CHALLENGE_SOLVE_TIME' => ['solve_time', '1m'],
        'CHALLENGE_SESSION_IDLE_TIMEOUT' => ['idle_timeout', '30m'],
        'CHALLENGE_SESSION_ABSOLUTE_LIFETIME' => ['absolute_lifetime', '24h'],
        'CHALLENGE_VALIDITY' => ['validity', '24h'],
    ];

    private const BINDINGS = [
        'CHALLENGE_SESSION_BIND_USER_AGENT' => ['bind_user_agent', 'yes'],
        'CHALLENGE_SESSION_BIND_IP' => ['bind_ip', 'yes'],
    ];

    /** @param array<string, mixed> $settings */
    public static function compile(array $settings, ?string $key): ?array
    {
        if ($key === null) {
            if (array_intersect_key($settings, self::DURATIONS + self::BINDINGS) !== []) {
                throw new SyncFailed('The bundle has challenge session settings but no challenge session key');
            }

            return null;
        }

        $section = ['key' => $key];
        foreach (self::DURATIONS as $name => [$field, $default]) {
            $value = array_key_exists($name, $settings) ? $settings[$name] : $default;
            $seconds = \is_string($value) ? Duration::parse($value, 's') : null;
            if ($seconds === null || $seconds <= 0 || $seconds >= 2 ** 62) {
                throw new SyncFailed("{$name} must be a positive duration");
            }
            $section[$field] = $seconds;
        }
        foreach (self::BINDINGS as $name => [$field, $default]) {
            $value = array_key_exists($name, $settings) ? $settings[$name] : $default;
            if ($value !== 'yes' && $value !== 'no') {
                throw new SyncFailed("{$name} must be yes or no");
            }
            $section[$field] = $value === 'yes';
        }

        return $section;
    }
}
