<?php

declare(strict_types=1);

namespace Brama;

/**
 * A list of PCRE patterns tried one at a time, first match wins.
 *
 * As in BunkerWeb, which calls ngx.re.match with only the "o" option: case-sensitive,
 * unanchored, and bytes rather than UTF-8. A pattern that fails to run never matches and the
 * others are still tried. Trying them one at a time was measured faster than joining them into
 * one alternation: 150 against 320 to 480 microseconds for the 699 default user agent patterns.
 */
final class Patterns
{
    private const DELIMITER = "\x01";

    /** @param list<string> $regexes */
    private function __construct(private readonly array $regexes)
    {
    }

    /**
     * @param list<string> $patterns
     * @return array{compiled: list<string>, invalid: list<string>}
     */
    public static function compile(array $patterns): array
    {
        $compiled = [];
        $invalid = [];
        foreach ($patterns as $pattern) {
            $regex = self::DELIMITER . $pattern . self::DELIMITER;
            if (str_contains($pattern, self::DELIMITER) || @preg_match($regex, '') === false) {
                $invalid[] = $pattern;
            } else {
                $compiled[] = $regex;
            }
        }

        return ['compiled' => $compiled, 'invalid' => $invalid];
    }

    /** @param list<string> $compiled */
    public static function fromCompiled(array $compiled): self
    {
        return new self($compiled);
    }

    public function isEmpty(): bool
    {
        return $this->regexes === [];
    }

    public function firstMatch(string $subject, ErrorCounter $errors): ?string
    {
        foreach ($this->regexes as $regex) {
            $result = @preg_match($regex, $subject);
            if ($result === 1) {
                return substr($regex, 1, -1);
            }
            if ($result === false) {
                $errors->increment('regex_failed');
            }
        }

        return null;
    }
}
