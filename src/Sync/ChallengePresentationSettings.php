<?php

declare(strict_types=1);

namespace Brama\Sync;

use Brama\ChallengePresentation;

final class ChallengePresentationSettings
{
    /**
     * @param array<string, mixed> $settings
     * @return array{shop_name: string, logo_path: string, primary_color: string, translations: array<string, array<string, string>>}|null
     */
    public static function compile(array $settings): ?array
    {
        $branding = [
            'shop_name' => self::value($settings, 'CHALLENGE_SHOP_NAME', '/^[^\p{Cc}]{0,120}$/uD'),
            'logo_path' => self::value($settings, 'CHALLENGE_LOGO_PATH', '#^(?=.{0,512}$)(?:/(?!\.{1,2}(?:/|$))[a-zA-Z0-9._~-]+)*$#D'),
            'primary_color' => self::value($settings, 'CHALLENGE_PRIMARY_COLOR', '/^(?:#[0-9a-fA-F]{6})?$/D'),
        ];
        $translations = [];
        foreach (array_keys(ChallengePresentation::MESSAGES) as $name) {
            $key = 'CHALLENGE_' . strtoupper($name);
            $value = self::value($settings, $key, '//u');
            $messages = self::translations($key, $value);
            foreach ($messages as $locale => $message) {
                $translations[$locale][$name] = $message;
            }
        }

        return implode('', $branding) === '' && $translations === []
            ? null
            : $branding + ['translations' => $translations];
    }

    private static function value(array $settings, string $key, string $pattern): string
    {
        $value = array_key_exists($key, $settings) ? $settings[$key] : '';
        if (!\is_string($value) || preg_match($pattern, $value) !== 1) {
            throw new SyncFailed("Invalid {$key}");
        }

        return $value;
    }

    /** @return array<string, string> */
    private static function translations(string $key, string $value): array
    {
        if (strlen($value) > 16_384) {
            throw new SyncFailed("Invalid {$key}");
        }

        $translations = [];
        foreach (preg_split('/\r\n|\n|\r/', $value) as $line) {
            if (trim($line, " \t") === '') {
                continue;
            }
            if (preg_match('/^ *([a-zA-Z]{2,8}(?:-[a-zA-Z0-9]{1,8}){0,4}) *: *([^\p{Cc}]{1,400})$/uD', $line, $parts) !== 1) {
                throw new SyncFailed("Invalid {$key}");
            }
            $locale = strtolower($parts[1]);
            $text = trim($parts[2], ' ');
            if ($text === '' || isset($translations[$locale]) || count($translations) >= 16) {
                throw new SyncFailed("Invalid {$key}");
            }
            $translations[$locale] = $text;
        }

        return $translations;
    }
}
