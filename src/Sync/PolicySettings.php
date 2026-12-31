<?php

declare(strict_types=1);

namespace Brama\Sync;

use Brama\AllowedMethods;
use Brama\Antibot;
use Brama\Cors;
use Brama\Duration;
use Brama\EnvFile;
use Brama\IpNetworks;
use Brama\Limit;
use Brama\ResponseEdits;

/**
 * The bundle's settings that this engine can use (ADR 0012). A setting it does not know, or whose
 * value it cannot read, counts as not sent, so that the rest of a newer policy still applies.
 * settings.json lists the names it knows, a numbered one with _N, and the choices of each that has
 * a fixed set. Each release's copy of that file tells Brama Cloud what the release supports.
 */
final class PolicySettings
{
    /** BunkerWeb's check, which never stores a value that fails it. */
    private const STATUS_CODES = '/^( *[1-5]\d{2} *)+$/D';
    /** Not BunkerWeb's "^[1-9][0-9]*", which has no end and lets "10abc" through to tonumber(). */
    private const THRESHOLD = '/^[1-9]\d{0,17}$/D';

    private const NUMBERED = '/^(LIMIT_REQ|ANTIBOT|REDIRECT|CORS)_[A-Z0-9_]+_([0-9]+)$/D';

    /**
     * What an unreadable value takes with it, where doing without the value alone could challenge
     * or refuse shoppers the customer exempted.
     */
    private const NEEDED_BY = [
        'AUTH_BASIC_LOCATION' => ['USE_AUTH_BASIC'],
        'AUTH_BASIC_EXEMPT_URI' => ['USE_AUTH_BASIC'],
        'CONTENT_SECURITY_POLICY_REPORT_ONLY' => ['CONTENT_SECURITY_POLICY'],
        'ALLOWED_METHODS' => ['USE_ALLOWED_METHODS'],
        'ALLOWED_METHODS_PATHS' => ['USE_ALLOWED_METHODS'],
        'CORS_ALLOW_ORIGIN' => ['USE_CORS'],
        'ANTIBOT_EXEMPT_URI' => ['USE_ANTIBOT', 'ANTIBOT_UNDER_ATTACK'],
        'ANTIBOT_EXEMPT_IP' => ['USE_ANTIBOT', 'ANTIBOT_UNDER_ATTACK'],
        'ANTIBOT_AUTOMATIC_FORM_URI' => ['ANTIBOT_AUTOMATIC'],
    ];

    /**
     * @param array<string, string> $usable
     * @param list<string> $ignored the settings whose value the engine cannot use
     */
    private function __construct(public readonly array $usable, public readonly array $ignored)
    {
    }

    /** @param array<mixed> $sent */
    public static function read(array $sent): self
    {
        $known = self::known();
        $usable = [];
        $ignored = [];
        foreach ($sent as $name => $value) {
            $name = (string) $name;
            $pattern = (string) preg_replace('/_[0-9]+$/D', '_N', $name);
            if (!\array_key_exists($pattern, $known)) {
                // A field this engine does not know may narrow its rule, so the rule goes too.
                if ($value !== '' && preg_match(self::NUMBERED, $name) === 1) {
                    $ignored[] = $name;
                }
            } elseif (\is_string($value) && ($known[$pattern] === null ? self::readable($pattern, $value) : \in_array($value, $known[$pattern], true))) {
                $usable[$name] = $value;
            } elseif ($value !== '' || in_array($name, ['ALLOWED_METHODS', 'AUTH_BASIC_LOCATION', 'AUTH_BASIC_TEXT'], true)) {
                $ignored[] = $name;
            }
        }

        foreach ($ignored as $name) {
            $usable = array_diff_key($usable, array_flip(self::NEEDED_BY[$name] ?? []));
            if (preg_match(self::NUMBERED, $name, $rule) === 1) {
                $usable = array_filter(
                    $usable,
                    static fn (string $other): bool => preg_match(self::NUMBERED, $other, $match) !== 1 || [$match[1], $match[2]] !== [$rule[1], $rule[2]],
                    ARRAY_FILTER_USE_KEY,
                );
            }
        }
        sort($ignored);

        return new self($usable, $ignored);
    }

    /** @return array<string, list<string>|null> the choices, or null for a free-form setting, by name */
    private static function known(): array
    {
        return json_decode((string) file_get_contents(__DIR__ . '/settings.json'), true, flags: JSON_THROW_ON_ERROR);
    }

    private static function readable(string $name, string $value): bool
    {
        if (preg_match('//u', $value) !== 1) {
            return false;
        }
        if (str_starts_with($name, 'CHALLENGE_')) {
            try {
                ChallengePresentationSettings::compile([$name => $value]);
                ChallengeSessionSettings::compile([$name => $value], '');
            } catch (SyncFailed) {
                return false;
            }

            return true;
        }

        if (str_starts_with($name, 'AUTH_BASIC_')) {
            try {
                BasicAuthSettings::compile(['USE_AUTH_BASIC' => 'yes', $name => $value], []);
            } catch (SyncFailed) {
                return false;
            }

            return true;
        }

        if (str_starts_with($name, 'CORS_')) {
            return Cors::validValue(preg_replace('/_N$/D', '', $name), $value);
        }

        return match ($name) {
            'CUSTOM_RESPONSE_HEADERS', 'REMOVE_RESPONSE_HEADERS', 'RESPONSE_COOKIE_ATTRIBUTES' => ResponseEdits::parse($name, $value) !== null,
            'ALLOWED_METHODS' => AllowedMethods::parseList($value) !== null,
            'ALLOWED_METHODS_PATHS' => AllowedMethods::parsePaths($value) !== null,
            'LIMIT_REQ_RATE', 'LIMIT_REQ_RATE_N' => preg_match(Limit::RATE, $value) === 1,
            'ANTIBOT_AUTOMATIC_RATE' => preg_match(Antibot::RATE, $value) === 1,
            'ANTIBOT_RATE_N' => $value === '' || preg_match(Antibot::RATE, $value) === 1,
            'BAD_BEHAVIOR_STATUS_CODES' => preg_match(self::STATUS_CODES, $value) === 1,
            'BAD_BEHAVIOR_THRESHOLD', 'ANTIBOT_BAN_THRESHOLD' => preg_match(self::THRESHOLD, $value) === 1,
            'BAD_BEHAVIOR_COUNT_TIME', 'BAD_BEHAVIOR_BAN_TIME' => Duration::parse($value, 's') !== null,
            'ANTIBOT_BAN_COUNT_TIME' => Duration::parse($value, 's') > 0,
            'ANTIBOT_EXEMPT_URI', 'ANTIBOT_AUTOMATIC_FORM_URI' => array_filter(EnvFile::split($value), static fn (string $pattern): bool => !Antibot::isPattern($pattern)) === [],
            'ANTIBOT_AUTOMATIC_TOOLS', 'ANTIBOT_URL_N', 'ANTIBOT_USER_AGENT_N' => $value === '' || Antibot::isPattern($value),
            'ANTIBOT_EXEMPT_IP' => IpNetworks::compile(EnvFile::split($value))['invalid'] === [],
            'ANTIBOT_UNDER_ATTACK' => $value === '' || Antibot::activation($value) !== null,
            default => true,
        };
    }
}
