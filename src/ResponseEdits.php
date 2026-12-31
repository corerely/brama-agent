<?php

declare(strict_types=1);

namespace Brama;

final class ResponseEdits
{
    private const TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]";
    private const KEYS = ['CUSTOM_RESPONSE_HEADERS', 'REMOVE_RESPONSE_HEADERS', 'RESPONSE_COOKIE_ATTRIBUTES'];

    public static function compile(array $settings): array
    {
        $rules = [];
        foreach (self::KEYS as $key) {
            $entries = self::parse($key, $settings[$key] ?? '');
            if ($entries !== null && $entries !== []) {
                $rules[$key] = $entries;
            }
        }

        return $rules;
    }

    public static function parse(string $key, string $value): ?array
    {
        if (strlen($value) > 16384) {
            return null;
        }

        $entries = [];
        foreach (explode("\n", str_replace("\r\n", "\n", $value)) as $line) {
            if ($line === '') {
                continue;
            }
            if (preg_match('/\A[\x20-\x7e]{1,4096}\z/', $line) !== 1) {
                return null;
            }

            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $entry = match ($key) {
                'CUSTOM_RESPONSE_HEADERS' => self::headerRule($line, true),
                'REMOVE_RESPONSE_HEADERS' => self::headerRule($line, false),
                'RESPONSE_COOKIE_ATTRIBUTES' => self::cookieRule($line),
            };
            if ($entry === null || isset($entries[$entry[0]])) {
                return null;
            }
            $entries[$entry[0]] = $entry[1];
        }

        return $entries;
    }

    private static function headerRule(string $line, bool $add): ?array
    {
        $parts = explode(':', $line, 2);
        $name = strtolower($parts[0]);
        $value = trim($parts[1] ?? '');
        if (preg_match('/\A' . self::TOKEN . '+\z/', $name) !== 1
            || ($add ? $value === '' : count($parts) !== 1)
            || str_starts_with($name, 'access-control-')
            || str_starts_with($name, 'x-accel-')
            || str_starts_with($name, 'x-brama-')
            || in_array($name, [
                'content-length', 'set-cookie', 'set-cookie2', 'location', 'status', 'connection', 'keep-alive',
                'proxy-connection', 'transfer-encoding', 'upgrade', 'te', 'trailer',
                'content-type', 'content-encoding', 'www-authenticate', 'proxy-authenticate', 'cache-control',
                'vary', 'refresh', 'x-sendfile', 'x-xss-protection', 'content-security-policy',
                'content-security-policy-report-only', 'permissions-policy', 'strict-transport-security',
                'referrer-policy', 'x-frame-options', 'x-content-type-options', 'x-dns-prefetch-control',
            ], true)) {
            return null;
        }

        return [$name, $value];
    }

    private static function cookieRule(string $line): ?array
    {
        [$name, $flags] = array_pad(explode(' ', $line, 2), 2, '');
        if (preg_match('/\A' . self::TOKEN . '+\z/', $name) !== 1
            || ($name !== '*' && str_contains($name, '*'))
            || in_array($name, [ChallengeCookie::NAME, ChallengeAttempt::COOKIE], true)) {
            return null;
        }

        $attributes = [];
        foreach (explode(' ', $flags) as $flag) {
            if ($flag === '') {
                continue;
            }
            $attribute = strtolower(explode('=', $flag, 2)[0]);
            if (!in_array($flag, ['Secure', 'HttpOnly', 'SameSite=Lax', 'SameSite=Strict', 'SameSite=None'], true)
                || isset($attributes[$attribute])) {
                return null;
            }
            $attributes[$attribute] = $flag;
        }
        if ($attributes === [] || (($attributes['samesite'] ?? '') === 'SameSite=None' && !isset($attributes['secure']))) {
            return null;
        }

        return [$name, $attributes];
    }

    public static function apply(array $rules, SecurityMode $mode): bool
    {
        $existing = [];
        $cookies = [];
        foreach (headers_list() as $line) {
            [$name, $value] = explode(':', $line, 2);
            $name = strtolower($name);
            $existing[$name][] = trim($value);
            if ($name === 'set-cookie') {
                $cookies[] = $line;
            }
        }

        $changed = false;
        $add = $rules['CUSTOM_RESPONSE_HEADERS'] ?? [];
        foreach (array_diff_key($rules['REMOVE_RESPONSE_HEADERS'] ?? [], $add) as $name => $_) {
            if (isset($existing[$name])) {
                if ($mode === SecurityMode::Block) {
                    header_remove((string) $name);
                }
                $changed = true;
            }
        }
        foreach ($add as $name => $value) {
            if (($existing[$name] ?? []) !== [$value]) {
                if ($mode === SecurityMode::Block) {
                    header("{$name}: {$value}", true);
                }
                $changed = true;
            }
        }

        $cookieRules = $rules['RESPONSE_COOKIE_ATTRIBUTES'] ?? [];
        if ($cookieRules === []) {
            return $changed;
        }
        $updated = array_map(static fn (string $line): string => self::editCookie($line, $cookieRules), $cookies);
        if ($updated === $cookies) {
            return $changed;
        }
        if ($mode === SecurityMode::Block) {
            header_remove('Set-Cookie');
            foreach ($updated as $line) {
                header($line, false);
            }
        }

        return true;
    }

    private static function editCookie(string $line, array $rules): string
    {
        $parts = explode(';', $line);
        $pair = explode('=', substr($parts[0], strpos($parts[0], ':') + 1), 2);
        $name = trim($pair[0]);
        if (count($pair) !== 2 || preg_match('/\A' . self::TOKEN . '+\z/', $name) !== 1
            || in_array($name, [ChallengeCookie::NAME, ChallengeAttempt::COOKIE], true)) {
            return $line;
        }
        $attributes = $rules[$name] ?? $rules['*'] ?? [];
        if ($attributes === []) {
            return $line;
        }

        $updated = [array_shift($parts)];
        $seen = [];
        foreach ($parts as $part) {
            $attribute = strtolower(trim(explode('=', $part, 2)[0]));
            if (!isset($attributes[$attribute])) {
                $updated[] = $part;
            } elseif (!isset($seen[$attribute]) && strcasecmp(trim($part), $attributes[$attribute]) === 0) {
                $updated[] = $part;
                $seen[$attribute] = true;
            }
        }
        foreach (array_diff_key($attributes, $seen) as $flag) {
            $updated[] = ' ' . $flag;
        }

        return implode(';', $updated);
    }
}
