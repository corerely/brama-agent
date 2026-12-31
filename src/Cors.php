<?php

declare(strict_types=1);

namespace Brama;

final class Cors
{
    private const HEADERS = [
        'CORS_ALLOW_METHODS' => 'Access-Control-Allow-Methods',
        'CORS_ALLOW_HEADERS' => 'Access-Control-Allow-Headers',
        'CORS_EXPOSE_HEADERS' => 'Access-Control-Expose-Headers',
    ];

    public static function compile(array $settings): array
    {
        if (($settings['USE_CORS'] ?? 'no') !== 'yes') {
            return [];
        }

        $rules = [];
        foreach ($settings as $key => $value) {
            if (preg_match('/^CORS_PATH_([1-9][0-9]{0,8})$/D', $key, $match) !== 1 || $value === '') {
                continue;
            }
            $path = NginxUri::fromRequestTarget($value);
            if ($path !== null) {
                $rules[(int) $match[1]] = self::compileRule($settings, '_' . $match[1], rtrim($path, '/') ?: '/');
            }
        }
        ksort($rules, SORT_NUMERIC);
        if (($settings['CORS_ALLOW_ORIGIN'] ?? '') !== '') {
            $rules[] = self::compileRule($settings, '', null);
        }

        return array_values(array_filter($rules));
    }

    private static function compileRule(array $settings, string $suffix, ?string $path): ?array
    {
        $origins = EnvFile::split($settings['CORS_ALLOW_ORIGIN' . $suffix] ?? '');
        $credentials = ($settings['CORS_ALLOW_CREDENTIALS' . $suffix] ?? 'no') === 'yes';
        if ($origins === [] || (in_array('*', $origins, true) && ($credentials || $origins !== ['*']))) {
            return null;
        }
        $headers = [];
        foreach (self::HEADERS as $key => $name) {
            $value = $settings[$key . $suffix] ?? '';
            if ($value !== '') {
                $headers[$name] = $value;
            }
        }

        return [
            'path' => $path,
            'origins' => $origins,
            'deny' => ($settings['CORS_DENY_REQUEST' . $suffix] ?? 'no') === 'yes',
            'headers' => $headers,
            'credentials' => $credentials,
            'maxAge' => $settings['CORS_MAX_AGE' . $suffix] ?? '',
        ];
    }

    public static function validValue(string $key, string $value): bool
    {
        if ($value === '') {
            return true;
        }
        if (strlen($value) > 2048) {
            return false;
        }

        return match ($key) {
            'CORS_PATH' => str_starts_with($value, '/')
                && preg_match('~[?#\x00-\x20\x7f]|%(?![0-9a-f]{2})~i', $value) === 0
                && NginxUri::fromRequestTarget($value) !== null,
            'CORS_ALLOW_ORIGIN' => self::validOrigins($value),
            'CORS_MAX_AGE' => preg_match('/^[0-9]{1,9}$/D', $value) === 1,
            default => preg_match('/^[A-Za-z0-9!#$%&\x27*+.^_`|~-]+(?: *, *[A-Za-z0-9!#$%&\x27*+.^_`|~-]+)*$/D', $value) === 1,
        };
    }

    private static function validOrigins(string $value): bool
    {
        $origins = EnvFile::split($value);
        if ($origins === ['*']) {
            return true;
        }
        foreach ($origins as $origin) {
            if (!self::isOrigin($origin)) {
                return false;
            }
        }

        return $origins !== [];
    }

    private static function isOrigin(string $origin): bool
    {
        return preg_match('~^https?://(?:[a-z0-9.-]+|\[[0-9a-f:]+\])(?::[0-9]+)?$~D', $origin) === 1
            && filter_var($origin, FILTER_VALIDATE_URL) !== false;
    }

    public static function policy(array $rules, ?string $path): ?array
    {
        foreach ($rules as $rule) {
            $prefix = $rule['path'];
            if ($prefix === null || ($path !== null && ($path === $prefix || str_starts_with($path, rtrim($prefix, '/') . '/')))) {
                return $rule;
            }
        }

        return null;
    }

    public static function permission(array $policy, ?string $origin): ?string
    {
        if ($origin === null || (!self::isOrigin($origin) && $origin !== 'null')) {
            return null;
        }

        return $policy['origins'] === ['*'] ? '*' : (in_array($origin, $policy['origins'], true) ? $origin : null);
    }

    public static function allowsPreflight(array $policy, ?string $origin, mixed $method, mixed $headers): bool
    {
        if (self::permission($policy, $origin) === null
            || !is_string($method) || $method === '' || !is_string($headers) || strlen($method) > 2048 || strlen($headers) > 2048) {
            return false;
        }

        if (preg_match('/^[A-Za-z0-9!#$%&\x27*+.^_`|~-]+$/D', $method) !== 1) {
            return false;
        }

        $credentials = $policy['credentials'] ?? false;
        $methods = self::tokens($policy['headers']['Access-Control-Allow-Methods'] ?? '');
        if (!in_array($method, ['GET', 'HEAD', 'POST'], true) && !in_array($method, $methods, true)
            && ($credentials || !in_array('*', $methods, true))) {
            return false;
        }

        $headers = trim(str_replace("\t", ' ', $headers), ' ');
        if (!self::validValue('CORS_ALLOW_HEADERS', $headers)) {
            return false;
        }
        $allowed = self::tokens(strtolower($policy['headers']['Access-Control-Allow-Headers'] ?? ''));
        foreach (self::tokens(strtolower($headers)) as $name) {
            if (!in_array($name, $allowed, true)
                && ($credentials || $name === 'authorization' || !in_array('*', $allowed, true))) {
                return false;
            }
        }

        return true;
    }

    /** @return list<string> */
    private static function tokens(string $value): array
    {
        return $value === '' ? [] : array_map('trim', explode(',', $value));
    }

    public static function apply(array $policy, ?string $origin, bool $options, bool $preflight, SecurityMode $mode): bool
    {
        $existing = [];
        $vary = [];
        foreach (headers_list() as $header) {
            [$name, $value] = explode(':', $header, 2);
            $name = strtolower($name);
            if (str_starts_with($name, 'access-control-')) {
                $existing[$name][] = trim($value);
            } elseif ($name === 'vary') {
                $vary = array_merge($vary, array_map('trim', explode(',', strtolower($value))));
            }
        }

        $required = $options ? ['Origin', 'Access-Control-Request-Method', 'Access-Control-Request-Headers'] : ['Origin'];
        $missing = in_array('*', $vary, true) ? [] : array_filter(
            $required,
            static fn (string $name): bool => !in_array(strtolower($name), $vary, true),
        );
        $desired = [];
        $permission = self::permission($policy, $origin);
        if ($permission !== null) {
            $desired['Access-Control-Allow-Origin'] = $permission;
            if ($policy['credentials'] ?? false) {
                $desired['Access-Control-Allow-Credentials'] = 'true';
            }
            if ($preflight && ($policy['maxAge'] ?? '') !== '') {
                $desired['Access-Control-Max-Age'] = $policy['maxAge'];
            }
            $desired += $policy['headers'];
        }

        $normalized = array_map(static fn (string $value): array => [$value], array_change_key_case($desired));
        ksort($existing);
        ksort($normalized);
        $changed = $existing !== $normalized;
        if ($mode === SecurityMode::Block) {
            if ($missing !== []) {
                header('Vary: ' . implode(', ', $missing), false);
            }
            if ($changed) {
                foreach ($existing as $name => $_) {
                    header_remove($name);
                }
                foreach ($desired as $name => $value) {
                    header($name . ': ' . $value);
                }
            }
        }

        return $changed || $missing !== [];
    }
}
