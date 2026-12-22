<?php

declare(strict_types=1);

namespace Brama;

final class ChallengePresentation
{
    public const MESSAGES = [
        'cookie_title' => 'Cookie check',
        'cookie_message' => 'Confirm that your browser can receive cookies to continue.',
        'captcha_title' => 'Image check',
        'captcha_alt' => 'CAPTCHA code',
        'captcha_label' => 'Enter the six characters shown in the image',
        'captcha_incorrect' => 'That answer was incorrect. Try the new image.',
        'javascript_title' => 'JavaScript check',
        'javascript_pending' => 'Checking your browser. This page will continue automatically.',
        'javascript_disabled' => 'Enable JavaScript for this site and try again.',
        'javascript_expired' => 'The check has expired.',
        'javascript_failed' => 'Your browser could not run the check.',
        'retry_title' => 'Try the check again',
        'retry_message' => 'The check could not be completed. Try again with cookies enabled for this site.',
        'continue' => 'Continue',
        'retry_button' => 'Try again',
    ];

    /** @param array<string, string> $messages */
    public function __construct(
        public readonly string $shopName = '',
        public readonly string $logoPath = '',
        public readonly string $primaryColor = '',
        public readonly string $language = 'en',
        private readonly array $messages = [],
    ) {
    }

    public static function forRequest(Rules $rules, ?string $acceptLanguage): self
    {
        $settings = $rules->section('challenge_presentation') ?? [];
        $translations = $settings['translations'] ?? [];
        $language = self::preferredLanguage($acceptLanguage, $translations);

        return new self(
            $settings['shop_name'] ?? '',
            $settings['logo_path'] ?? '',
            $settings['primary_color'] ?? '',
            $language ?? 'en',
            $language === null ? [] : ($translations[$language] ?? []),
        );
    }

    public function message(string $name): string
    {
        return htmlspecialchars($this->messages[$name] ?? self::MESSAGES[$name], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /** @param array<string, array<string, string>> $translations */
    private static function preferredLanguage(?string $header, array $translations): ?string
    {
        if ($translations === [] || $header === null || strlen($header) > 4096) {
            return null;
        }

        $ranges = [];
        foreach (explode(',', strtolower($header)) as $item) {
            if (preg_match('/^(\*|[a-z]{1,8}(?:-[a-z0-9]{1,8})*) *(?:; *q=(0(?:\.\d{0,3})?|1(?:\.0{0,3})?))?$/D', trim($item), $parts) === 1) {
                $ranges[$parts[1]] ??= (float) ($parts[2] ?? 1);
            }
        }
        arsort($ranges, SORT_NUMERIC);

        $available = ['en' => true];
        foreach (array_keys($translations) as $language) {
            $available[$language] = true;
        }
        $available = array_keys($available);
        sort($available, SORT_STRING);
        foreach ($ranges as $range => $quality) {
            if ($quality === 0.0 || $range === '*') {
                continue;
            }
            $candidate = $range;
            do {
                if (\in_array($candidate, $available, true) && ($ranges[$candidate] ?? $quality) > 0) {
                    return $candidate;
                }
                foreach ($available as $language) {
                    if (str_starts_with($language, $candidate . '-') && ($ranges[$language] ?? $quality) > 0) {
                        return $language;
                    }
                }
                $separator = strrpos($candidate, '-');
                if ($separator === false) {
                    break;
                }
                $candidate = substr($candidate, 0, $separator);
            } while ($candidate !== '');
        }

        return null;
    }
}
