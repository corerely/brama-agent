<?php

declare(strict_types=1);

namespace Brama;

final class Blacklist
{
    private function __construct(
        private readonly IpNetworks $ip,
        private readonly IpNetworks $ignoreIp,
        private readonly Patterns $userAgent,
        private readonly Patterns $ignoreUserAgent,
        private readonly Patterns $uri,
        private readonly Patterns $ignoreUri,
    ) {
    }

    /**
     * @param array{ip?: list<string>, ignore_ip?: list<string>, user_agent?: list<string>,
     * @return array{section: array<string, mixed>, invalid: array<string, list<string>>}
     */
    public static function compile(array $lists): array
    {
        $section = [];
        $invalid = [];
        foreach (['ip', 'ignore_ip', 'user_agent', 'ignore_user_agent', 'uri', 'ignore_uri'] as $kind) {
            $entries = array_values(array_unique($lists[$kind] ?? []));
            $result = str_ends_with($kind, 'ip') ? IpNetworks::compile($entries) : Patterns::compile($entries);
            $section[$kind] = $result['compiled'];
            $invalid[$kind] = $result['invalid'];
        }

        return ['section' => $section, 'invalid' => $invalid];
    }

    /** @param array<string, mixed> $section */
    public static function fromSection(array $section): self
    {
        return new self(
            IpNetworks::fromCompiled($section['ip']),
            IpNetworks::fromCompiled($section['ignore_ip']),
            Patterns::fromCompiled($section['user_agent']),
            Patterns::fromCompiled($section['ignore_user_agent']),
            Patterns::fromCompiled($section['uri']),
            Patterns::fromCompiled($section['ignore_uri']),
        );
    }

    public function check(Request $request, ErrorCounter $errors): ?Decision
    {
        if ($request->ip !== null && !$this->ignoreIp->contains($request->ip) && $this->ip->contains($request->ip)) {
            return Decision::block('blacklist', 'failed_ip', ['id' => 'ip']);
        }

        if ($request->userAgent !== null) {
            $pattern = $this->listed($this->userAgent, $this->ignoreUserAgent, $request->userAgent, $errors);
            if ($pattern !== null) {
                return Decision::block('blacklist', 'failed_ua', ['id' => 'ua', 'ua' => $pattern]);
            }
        }

        $uri = $request->uri ?? $request->invalidUri;
        if ($uri !== null) {
            $pattern = $this->listed($this->uri, $this->ignoreUri, $uri, $errors);
            if ($pattern !== null) {
                return Decision::block('blacklist', 'failed_uri', ['id' => 'uri', 'uri' => $pattern]);
            }
        }

        return null;
    }

    private function listed(Patterns $list, Patterns $ignore, string $subject, ErrorCounter $errors): ?string
    {
        if ($ignore->firstMatch($subject, $errors) !== null) {
            return null;
        }

        return $list->firstMatch($subject, $errors);
    }
}
