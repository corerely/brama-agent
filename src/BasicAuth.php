<?php

declare(strict_types=1);

namespace Brama;

enum BasicAuth: string
{
    case Prompt = 'basic_auth_prompt';
    case Failure = 'basic_auth_failure';
    case Insecure = 'basic_auth_https_required';
    case Success = 'basic_auth_success';

    /** @param array<string, mixed> $section @param array<string, mixed> $server */
    public static function check(array $section, array $server, Request $request, ErrorCounter $errors): ?self
    {
        $uri = $request->uri;
        if (!$section['sitewide'] && ($uri === null || Patterns::fromCompiled($section['paths'])->firstMatch($uri, $errors) === null)) {
            return null;
        }
        if ($uri !== null && !$request->hasDotSegment() && Patterns::fromCompiled($section['exempt'])->firstMatch($uri, $errors) !== null) {
            return null;
        }
        if (!$request->https) {
            return self::Insecure;
        }

        $authorization = $server['HTTP_AUTHORIZATION'] ?? null;
        if ($authorization === null && isset($server['PHP_AUTH_USER'], $server['PHP_AUTH_PW'])) {
            return self::verify($section['users'], $server['PHP_AUTH_USER'], $server['PHP_AUTH_PW']);
        }
        if (!\is_string($authorization) || preg_match('/^Basic(?:[ \t]+|$)/iD', $authorization) !== 1) {
            return self::Prompt;
        }
        $encoded = trim(substr($authorization, 5));
        $decoded = \strlen($encoded) <= 256 ? base64_decode($encoded, true) : false;
        if ($decoded === false || !str_contains($decoded, ':')) {
            return self::Failure;
        }
        [$user, $password] = explode(':', $decoded, 2);

        return self::verify($section['users'], $user, $password);
    }

    /** @param array<string, string> $users */
    private static function verify(array $users, mixed $user, mixed $password): self
    {
        if (!\is_string($user) || !\is_string($password) || \strlen($password) > 72 || str_contains($password, "\0")) {
            return self::Failure;
        }
        $hash = $users[$user] ?? null;

        return $hash !== null && password_verify($password, $hash) ? self::Success : self::Failure;
    }

    public function denial(): ?Decision
    {
        return match ($this) {
            self::Success => null,
            self::Insecure => Decision::block($this->value, $this->value, []),
            default => Decision::block($this->value, $this->value, [], 401),
        };
    }
}
