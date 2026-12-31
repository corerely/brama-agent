<?php

declare(strict_types=1);

namespace Brama;

final class Blacklist
{
    private function __construct(
        private readonly AccessList $list,
        private readonly AccessList $ignore,
        private readonly ?Crawlers $crawlers,
    ) {
    }

    /**
     * @param array<string, list<string>> $lists
     * @return array{section: array<string, mixed>, invalid: array<string, list<string>>}
     */
    public static function compile(array $lists): array
    {
        return AccessList::compile($lists + array_fill_keys([
            'ip', 'ignore_ip', 'user_agent', 'ignore_user_agent', 'uri', 'ignore_uri',
        ], []));
    }

    /** @param array<string, mixed> $section */
    public static function fromSection(array $section, ?Crawlers $crawlers = null): self
    {
        return new self(AccessList::fromSection($section), AccessList::fromSection($section, 'ignore_'), $crawlers);
    }

    public function check(Request $request, ErrorCounter $errors, ?GeoIp $geo = null): ?Decision
    {
        if (!$this->ignore->ip($request->ip) && $this->list->ip($request->ip)) {
            return Decision::block('blacklist', 'failed_ip', ['id' => 'ip']);
        }

        $suffix = $this->list->rdns($request->ip, $this->crawlers, $errors);
        if ($suffix !== null && $this->ignore->rdns($request->ip, $this->crawlers, $errors) === null) {
            return Decision::block('blacklist.rdns', 'failed_rdns', ['id' => 'rdns', 'rdns' => $suffix]);
        }

        $asn = $this->list->asn($request->ip, $geo, $errors);
        if (\is_int($asn) && !\is_int($this->ignore->asn($request->ip, $geo, $errors))) {
            return Decision::block('blacklist.asn', 'failed_asn', ['id' => 'asn', 'asn' => (string) $asn]);
        }

        if ($this->ignore->userAgent($request->userAgent, $errors) === null) {
            $pattern = $this->list->userAgent($request->userAgent, $errors);
            if ($pattern !== null) {
                return Decision::block('blacklist', 'failed_ua', ['id' => 'ua', 'ua' => $pattern]);
            }
        }

        $uri = $request->uri ?? $request->invalidUri;
        if ($this->ignore->uri($uri, $errors) === null) {
            $pattern = $this->list->uri($uri, $errors);
            if ($pattern !== null) {
                return Decision::block('blacklist', 'failed_uri', ['id' => 'uri', 'uri' => $pattern]);
            }
        }

        return null;
    }
}
