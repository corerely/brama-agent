<?php

declare(strict_types=1);

namespace Brama\Sync;

use Brama\Patterns;

final class BasicAuthSettings
{
    /** @param array<string, string> $settings @param array<string, string> $users @return array<string, mixed>|null */
    public static function compile(array $settings, array $users): ?array
    {
        if (($settings['USE_AUTH_BASIC'] ?? 'no') !== 'yes') {
            return null;
        }
        $scope = $settings['AUTH_BASIC_LOCATION'] ?? 'sitewide';
        $sitewide = $scope === 'sitewide';
        $paths = $sitewide ? [] : self::patterns($scope);
        $exempt = self::patterns($settings['AUTH_BASIC_EXEMPT_URI'] ?? '');
        $realm = $settings['AUTH_BASIC_TEXT'] ?? 'Restricted area';
        if ((!$sitewide && $paths === []) || preg_match('/^[\x20-\x7e]{1,120}$/D', $realm) !== 1 || strpbrk($realm, '"\\') !== false) {
            throw new SyncFailed('The bundle has invalid Basic Auth settings');
        }

        return ['sitewide' => $sitewide, 'paths' => $paths, 'exempt' => $exempt, 'users' => $users, 'realm' => $realm];
    }

    /** @return list<string> */
    private static function patterns(string $value): array
    {
        $parts = preg_split('/\s+/', $value, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $patterns = Patterns::compile($parts);
        if ($patterns['invalid'] !== []) {
            throw new SyncFailed('The bundle has an invalid Basic Auth path pattern');
        }

        return $patterns['compiled'];
    }
}
