<?php

declare(strict_types=1);

namespace Brama;

final class AllowedMethods
{
    private const TOKEN = "[!#$%&'*+.\x60^_\x7c~0-9A-Za-z-]+";
    private const PATH = '~^/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]*$~D';

    /** @return list<string>|null */
    public static function parseList(string $value): ?array
    {
        if (preg_match('@^' . self::TOKEN . '(?:[ \t]+' . self::TOKEN . ')*$@D', trim($value, " \t")) !== 1) {
            return null;
        }

        return array_values(array_unique(preg_split('/[ \t]+/', trim($value, " \t"))));
    }

    /** @return array<string, list<string>>|null */
    public static function parsePaths(string $value): ?array
    {
        $paths = [];
        foreach (preg_split('/\r\n|\r|\n/', $value) as $line) {
            $line = trim($line, " \t");
            if ($line === '') {
                continue;
            }
            [$path, $methods] = preg_split('/[ \t]+/', $line, 2) + [1 => ''];
            if (preg_match(self::PATH, $path) !== 1 || preg_match('~/(?:\.|\.\.)(?:/|$)~D', $path) === 1) {
                return null;
            }
            $path = rtrim($path, '/') ?: '/';
            $allowed = self::parseList($methods);
            if (isset($paths[$path]) || $allowed === null) {
                return null;
            }
            $paths[$path] = $allowed;
        }
        uksort($paths, static fn (string $a, string $b): int => \strlen($b) <=> \strlen($a));

        return $paths;
    }

    /** @param array{site: list<string>, paths: array<string, list<string>>} $section */
    public static function check(array $section, Request $request): ?Decision
    {
        if ($request->method === null) {
            return null;
        }

        $methods = $section['site'];
        if ($request->uri !== null && !$request->hasDotSegment()) {
            foreach ($section['paths'] as $path => $allowed) {
                if ($request->uri === $path || str_starts_with($request->uri, rtrim($path, '/') . '/')) {
                    $methods = $allowed;
                    break;
                }
            }
        }
        if (\in_array($request->method, $methods, true)) {
            return null;
        }

        return Decision::block('method_not_allowed', 'failed_method', [
            'allow' => implode(', ', $methods),
        ], 405);
    }
}
