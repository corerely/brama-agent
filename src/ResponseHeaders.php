<?php

declare(strict_types=1);

namespace Brama;

final class ResponseHeaders
{
    private const NAMES = [
        'REFERRER_POLICY' => 'Referrer-Policy',
        'X_FRAME_OPTIONS' => 'X-Frame-Options',
        'X_CONTENT_TYPE_OPTIONS' => 'X-Content-Type-Options',
        'X_DNS_PREFETCH_CONTROL' => 'X-DNS-Prefetch-Control',
    ];

    /** @param array<string, string> $settings
     *  @return array<string, array{value: string, replace: bool}>
     */
    public static function compile(array $settings): array
    {
        $headers = [];
        foreach (self::NAMES as $key => $name) {
            $value = $settings[$key] ?? '';
            if ($value !== '') {
                $headers[$name] = ['value' => $value, 'replace' => ($settings[$key . '_REPLACE'] ?? 'no') === 'yes'];
            }
        }

        $csp = $settings['CONTENT_SECURITY_POLICY'] ?? '';
        if (self::isPolicyValue($csp)) {
            $name = ($settings['CONTENT_SECURITY_POLICY_REPORT_ONLY'] ?? 'no') === 'yes'
                ? 'Content-Security-Policy-Report-Only'
                : 'Content-Security-Policy';
            $headers[$name] = ['value' => $csp, 'replace' => ($settings['CONTENT_SECURITY_POLICY_REPLACE'] ?? 'no') === 'yes'];
        }

        $permissions = $settings['PERMISSIONS_POLICY'] ?? '';
        if (self::isPolicyValue($permissions)) {
            $headers['Permissions-Policy'] = ['value' => $permissions, 'replace' => ($settings['PERMISSIONS_POLICY_REPLACE'] ?? 'no') === 'yes'];
        }

        $maxAge = $settings['STRICT_TRANSPORT_SECURITY'] ?? '';
        if (preg_match('/\A[0-9]{1,10}\z/', $maxAge) === 1) {
            $value = 'max-age=' . $maxAge;
            if (($settings['STRICT_TRANSPORT_SECURITY_INCLUDE_SUBDOMAINS'] ?? 'no') === 'yes') {
                $value .= '; includeSubDomains';
            }
            if (($settings['STRICT_TRANSPORT_SECURITY_PRELOAD'] ?? 'no') === 'yes') {
                $value .= '; preload';
            }
            $headers['Strict-Transport-Security'] = ['value' => $value, 'replace' => ($settings['STRICT_TRANSPORT_SECURITY_REPLACE'] ?? 'no') === 'yes'];
        }

        return $headers;
    }

    private static function isPolicyValue(string $value): bool
    {
        return trim($value) !== '' && preg_match('/\A[\x20-\x7e]{1,8192}\z/', $value) === 1;
    }

    /** @param array<string, array{value: string, replace: bool}> $configured */
    public static function apply(array $configured, SecurityMode $mode, bool $protectedPage, bool $https): bool
    {
        $existing = [];
        foreach (headers_list() as $line) {
            [$name, $value] = explode(':', $line, 2);
            $existing[strtolower($name)][] = trim($value);
        }

        $changed = false;
        foreach ($configured as $name => ['value' => $value, 'replace' => $replace]) {
            if ($name === 'Strict-Transport-Security' && !$https) {
                continue;
            }
            $values = $existing[strtolower($name)] ?? [];
            if ($values === [$value] || ($values !== [] && (!$replace || $protectedPage))) {
                continue;
            }
            if ($mode === SecurityMode::Block) {
                header("{$name}: {$value}", true);
            }
            $changed = true;
        }

        return $changed;
    }
}
