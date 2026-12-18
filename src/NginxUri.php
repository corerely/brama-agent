<?php

declare(strict_types=1);

namespace Brama;

/**
 * nginx's $uri from a raw request target: the path without the query string, percent-decoded,
 * with repeated slashes merged and "." and ".." resolved. A decoded character is parsed again,
 * so "%2e%2e" works as ".." and "%2F" as "/", except that a decoded "%", "#" or "?" stays a
 * literal character. Checked against nginx 1.30.6 (see NginxUriTest).
 */
final class NginxUri
{
    private const USUAL = 0;
    private const SLASH = 1;
    private const DOT = 2;
    private const DOT_DOT = 3;
    private const QUOTED = 4;
    private const QUOTED_SECOND = 5;

    /** @return string|null null where nginx answers 400, such as "/.." or "%00" */
    public static function fromRequestTarget(string $target): ?string
    {
        if (str_starts_with($target, '/')) {
            return self::parse($target, '');
        }

        // The absolute form, "http://host/path". nginx starts $uri at the path, and an empty
        // path counts as "/".
        if (preg_match('~^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*~', $target, $match) === 1) {
            $rest = substr($target, \strlen($match[0]));

            return str_starts_with($rest, '/') ? self::parse($rest, '') : self::parse($rest, '/');
        }

        return null;
    }

    /** Merge adjacent slashes while normalizing the path. */
    private static function parse(string $in, string $u): ?string
    {
        $end = \strlen($in);
        // nginx always has a character after the URI. It is read but never parsed.
        $in .= "\n";
        $state = self::USUAL;
        $quotedState = self::USUAL;
        $decoded = 0;
        $p = 0;
        $ch = $in[$p++];

        while ($p <= $end) {
            switch ($state) {
                case self::USUAL:
                    switch ($ch) {
                        case '/':
                            $state = self::SLASH;
                            $u .= $ch;
                            break;
                        case '%':
                            $quotedState = $state;
                            $state = self::QUOTED;
                            break;
                        case '?':
                        case '#':
                            return $u;
                        default:
                            $u .= $ch;
                    }
                    $ch = $in[$p++];
                    break;

                case self::SLASH:
                    switch ($ch) {
                        case '/':
                            break;
                        case '.':
                            $state = self::DOT;
                            $u .= $ch;
                            break;
                        case '%':
                            $quotedState = $state;
                            $state = self::QUOTED;
                            break;
                        case '?':
                        case '#':
                            return $u;
                        default:
                            $state = self::USUAL;
                            $u .= $ch;
                    }
                    $ch = $in[$p++];
                    break;

                case self::DOT:
                    switch ($ch) {
                        case '/':
                            $state = self::SLASH;
                            $u = substr($u, 0, -1);
                            break;
                        case '.':
                            $state = self::DOT_DOT;
                            $u .= $ch;
                            break;
                        case '%':
                            $quotedState = $state;
                            $state = self::QUOTED;
                            break;
                        case '?':
                        case '#':
                            return substr($u, 0, -1);
                        default:
                            $state = self::USUAL;
                            $u .= $ch;
                    }
                    $ch = $in[$p++];
                    break;

                case self::DOT_DOT:
                    switch ($ch) {
                        case '/':
                        case '?':
                        case '#':
                            $u = self::upOneSegment($u);
                            if ($u === null || $ch !== '/') {
                                return $u;
                            }
                            $state = self::SLASH;
                            break;
                        case '%':
                            $quotedState = $state;
                            $state = self::QUOTED;
                            break;
                        default:
                            $state = self::USUAL;
                            $u .= $ch;
                    }
                    $ch = $in[$p++];
                    break;

                case self::QUOTED:
                    $digit = self::hexValue($ch);
                    if ($digit === null) {
                        return null;
                    }
                    $decoded = $digit;
                    $state = self::QUOTED_SECOND;
                    $ch = $in[$p++];
                    break;

                case self::QUOTED_SECOND:
                    $digit = self::hexValue($ch);
                    if ($digit === null) {
                        return null;
                    }
                    $ch = \chr(($decoded << 4) + $digit);

                    if ($ch === '%' || $ch === '#' || $ch === '?') {
                        $state = self::USUAL;
                        $u .= $ch;
                        $ch = $in[$p++];
                        break;
                    }
                    if ($ch === "\0") {
                        return null;
                    }

                    $state = $quotedState;
                    break;
            }
        }

        return match ($state) {
            self::QUOTED, self::QUOTED_SECOND => null,
            self::DOT => substr($u, 0, -1),
            self::DOT_DOT => self::upOneSegment($u),
            default => $u,
        };
    }

    private static function upOneSegment(string $u): ?string
    {
        for ($i = \strlen($u) - 4; $i >= 0; $i--) {
            if ($u[$i] === '/') {
                return substr($u, 0, $i + 1);
            }
        }

        return null;
    }

    private static function hexValue(string $ch): ?int
    {
        $byte = \ord($ch);
        if ($byte >= 0x30 && $byte <= 0x39) {
            return $byte - 0x30;
        }
        $lower = $byte | 0x20;

        return $lower >= 0x61 && $lower <= 0x66 ? $lower - 0x61 + 10 : null;
    }
}
