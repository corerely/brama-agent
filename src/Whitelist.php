<?php

declare(strict_types=1);

namespace Brama;

final class Whitelist
{
    private function __construct(
        private readonly IpNetworks $ip,
        private readonly Patterns $userAgent,
        private readonly Patterns $uri,
    ) {
    }

    /**
     * @param list<string> $ip
     * @param list<string> $userAgent
     * @param list<string> $uri
     * @return array{section: array<string, mixed>, invalid: array<string, list<string>>}
     */
    public static function compile(array $ip, array $userAgent, array $uri): array
    {
        $ip = IpNetworks::compile(array_values(array_unique($ip)));
        $userAgent = Patterns::compile(array_values(array_unique($userAgent)));
        $uri = Patterns::compile(array_values(array_unique($uri)));

        return [
            'section' => ['ip' => $ip['compiled'], 'user_agent' => $userAgent['compiled'], 'uri' => $uri['compiled']],
            'invalid' => ['ip' => $ip['invalid'], 'user_agent' => $userAgent['invalid'], 'uri' => $uri['invalid']],
        ];
    }

    /** @param array<string, mixed> $section */
    public static function fromSection(array $section): self
    {
        return new self(
            IpNetworks::fromCompiled($section['ip']),
            Patterns::fromCompiled($section['user_agent']),
            Patterns::fromCompiled($section['uri']),
        );
    }

    public function check(Request $request, ErrorCounter $errors): ?Decision
    {
        if ($request->ip !== null && $this->ip->contains($request->ip)) {
            return Decision::allow('whitelist', 'passed_whitelist', ['id' => 'ip']);
        }

        if ($request->userAgent !== null) {
            $pattern = $this->userAgent->firstMatch($request->userAgent, $errors);
            if ($pattern !== null) {
                return Decision::allow('whitelist', 'passed_whitelist', ['id' => 'ua', 'ua' => $pattern]);
            }
        }

        if ($request->uri !== null) {
            $pattern = $this->uri->firstMatch($request->uri, $errors);
            if ($pattern !== null && !$request->hasDotSegment()) {
                return Decision::allow('whitelist', 'passed_whitelist', ['id' => 'uri', 'uri' => $pattern]);
            }
        }

        return null;
    }
}
