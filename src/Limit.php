<?php

declare(strict_types=1);

namespace Brama;

final class Limit
{
    private const FALLBACK = '/';
    /** A rate as LIMIT_REQ_RATE writes it; BunkerWeb's setting accepts nothing else. */
    public const RATE = '/^(\d+)r\/([smhd])$/D';
    public const SECONDS = ['s' => 1, 'm' => 60, 'h' => 3600, 'd' => 86400];

    /**
     * @param array<string, array{int, string, string}> $rates
     * @param array{int, string, string}|null $fallback
     */
    private function __construct(
        private readonly Patterns $patterns,
        private readonly array $rates,
        private readonly ?array $fallback,
    ) {
    }

    /**
     * @param list<array{url: string, rate: string}> $rules
     * @return array{section: array<string, mixed>, invalid: list<array{url: string, rate: string}>}
     */
    public static function compile(array $rules): array
    {
        $patterns = [];
        $rates = [];
        $fallback = null;
        $invalid = [];

        foreach ($rules as $rule) {
            if (preg_match(self::RATE, $rule['rate'], $match) !== 1) {
                $invalid[] = $rule;
                continue;
            }
            $rate = [(int) $match[1], $match[2], $rule['rate']];

            if (preg_match('/[\x00-\x1f\x7f]/', $rule['url']) === 1) {
                $invalid[] = $rule;
                continue;
            }
            if ($rule['url'] === self::FALLBACK) {
                $fallback ??= $rate;
            } elseif (!isset($rates[$rule['url']])) {
                if (Patterns::compile([$rule['url']])['invalid'] !== []) {
                    $invalid[] = $rule;
                    continue;
                }
                $patterns[] = $rule['url'];
                $rates[$rule['url']] = $rate;
            }
        }

        return [
            'section' => ['patterns' => Patterns::compile($patterns)['compiled'], 'rates' => $rates, 'fallback' => $fallback],
            'invalid' => $invalid,
        ];
    }

    /** @param array<string, mixed> $section */
    public static function fromSection(array $section): self
    {
        return new self(Patterns::fromCompiled($section['patterns']), $section['rates'], $section['fallback']);
    }

    public function check(Request $request, CounterStore $store, ErrorCounter $errors, bool $recordHit = true): ?Decision
    {
        $uri = $request->uri ?? $request->invalidUri;
        if ($request->ip === null || $uri === null) {
            return null;
        }

        $pattern = $this->patterns->firstMatch($uri, $errors);
        if ($pattern !== null) {
            [$max, $unit, $rate] = $this->rates[$pattern];
            $key = "limit:{$request->ip}:rule:" . sha1($pattern);
            $rule = $pattern;
        } elseif ($this->fallback !== null) {
            [$max, $unit, $rate] = $this->fallback;
            $key = "limit:{$request->ip}:path:" . sha1($uri);
            $rule = self::FALLBACK;
        } else {
            return null;
        }

        try {
            $count = $store->hit($key, self::SECONDS[$unit], $recordHit || $max === 0 ? $max : CounterStore::READ_WINDOW, time());
        } catch (StoreException) {
            $errors->increment('store_failed');

            return null;
        }

        if ($count <= $max) {
            return null;
        }

        return Decision::block(
            'limit',
            "limited_uri_{$rule}",
            ['uri' => $uri, 'current_rate' => (string) $count, 'rate_time' => $unit, 'rate' => $rate],
            429,
        );
    }
}
