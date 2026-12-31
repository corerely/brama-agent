<?php

declare(strict_types=1);

namespace Brama;

final class Redirect
{
    /** @param array<string, string> $settings */
    public static function compile(array $settings): array
    {
        $rules = [];
        foreach ($settings as $key => $to) {
            if (preg_match('/^REDIRECT_TO_([1-9][0-9]{0,8})$/D', $key, $match) !== 1) {
                continue;
            }
            $number = (int) $match[1];
            $from = $settings["REDIRECT_FROM_{$number}"] ?? '';
            $type = $settings["REDIRECT_MATCH_{$number}"] ?? 'exact';
            if (($settings["REDIRECT_ENABLED_{$number}"] ?? 'yes') === 'no' || !self::validDestination($to)) {
                continue;
            }
            if ($type === 'regex') {
                $pattern = Patterns::compile([$from])['compiled'][0] ?? null;
                if ($from === '' || $pattern === null) {
                    continue;
                }
                $from = $pattern;
            } else {
                $validPath = str_starts_with($from, '/') && preg_match('~[?#\x00-\x20\x7f]|%(?![0-9a-f]{2})~i', $from) !== 1;
                $from = $validPath ? NginxUri::fromRequestTarget($from) : null;
                if ($from === null) {
                    continue;
                }
            }
            $host = $settings["REDIRECT_SOURCE_HOST_{$number}"] ?? '';
            if ($host !== '' && filter_var(rtrim($host, '.'), FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false) {
                continue;
            }
            $rules[$number] = [
                'host' => strtolower(rtrim($host, '.')),
                'preserve_path' => ($settings["REDIRECT_PRESERVE_PATH_{$number}"] ?? 'no') === 'yes',
                'preserve_query' => ($settings["REDIRECT_PRESERVE_QUERY_{$number}"] ?? 'no') === 'yes',
                'from' => $from,
                'to' => $to,
                'type' => $type,
                'status' => (int) ($settings["REDIRECT_TO_STATUS_CODE_{$number}"] ?? '302'),
            ];
        }
        ksort($rules, SORT_NUMERIC);

        return array_values($rules);
    }

    public static function validDestination(string $to): bool
    {
        if ($to === '' || strlen($to) > 2048 || preg_match('/[^\x21-\x7e]/', $to) === 1
            || str_contains($to, '\\') || preg_match('/%(?![0-9a-f]{2})/i', $to) === 1) {
            return false;
        }
        if ($to[0] === '/') {
            return !str_starts_with($to, '//');
        }

        $url = parse_url($to);

        return filter_var($to, FILTER_VALIDATE_URL) !== false
            && strtolower($url['scheme'] ?? '') === 'https'
            && isset($url['host']) && !isset($url['user']) && !isset($url['pass']);
    }

    /** @return array{to: string, status: int}|null */
    public static function match(array $rules, Request $request, ErrorCounter $errors): ?array
    {
        if (!in_array($request->method, ['GET', 'HEAD'], true) || $request->uri === null) {
            return null;
        }
        $host = rtrim($request->host ?? '', '.');
        foreach ($rules as $rule) {
            if (($rule['host'] ?? '') !== '' && $rule['host'] !== $host) {
                continue;
            }
            $matches = match ($rule['type']) {
                'exact' => $request->uri === $rule['from'],
                'prefix' => str_starts_with($request->uri, $rule['from']),
                'regex' => Patterns::fromCompiled([$rule['from']])->firstMatch($request->uri, $errors) !== null,
            };
            if ($matches) {
                $destination = self::destination($rule, $request->requestUri);
                return $destination === null ? null : ['to' => $destination, 'status' => $rule['status']];
            }
        }

        return null;
    }

    private static function destination(array $rule, ?string $target): ?string
    {
        if (!($rule['preserve_path'] ?? false) && !($rule['preserve_query'] ?? false)) {
            return $rule['to'];
        }

        $target = preg_replace('~^[a-z][a-z0-9+.-]*://[^/?#]*~i', '', $target ?? '');
        [$path, $query] = array_pad(explode('?', explode('#', $target, 2)[0], 2), 2, null);
        [$destination, $fragment] = array_pad(explode('#', $rule['to'], 2), 2, null);
        [$base, $configuredQuery] = array_pad(explode('?', $destination, 2), 2, null);

        if ($rule['preserve_path'] ?? false) {
            $base = rtrim($base, '/') . ($path === '' ? '/' : $path);
        }
        if (($rule['preserve_query'] ?? false) && $query !== null) {
            $configuredQuery = match (true) {
                $configuredQuery === null, $configuredQuery === '' => $query,
                $query === '' => $configuredQuery,
                default => $configuredQuery . '&' . $query,
            };
        }

        $location = $base . ($configuredQuery === null ? '' : '?' . $configuredQuery)
            . ($fragment === null ? '' : '#' . $fragment);

        return self::validDestination($location) ? $location : null;
    }
}
