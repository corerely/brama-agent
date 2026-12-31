<?php

declare(strict_types=1);

namespace Brama;

final class Whitelist
{
    /** The names that stand for the bundle's crawler ranges, which join Google's and Bing's. */
    private const RANGE_NAMES = ['.googlebot.com', '.search.msn.com'];

    private function __construct(
        private readonly AccessList $list,
        private readonly ?IpNetworks $crawlerIp,
        private readonly ?Crawlers $crawlers,
    ) {
    }

    /**
     * @param list<string> $ip
     * @param list<string> $userAgent
     * @param list<string> $uri
     * @param list<string> $rdns host name suffixes, each with a leading dot
     * @param list<string> $crawlerRanges the bundle's, already checked
     * @param list<string> $asn
     * @return array{section: array<string, mixed>, invalid: array<string, list<string>>}
     */
    public static function compile(array $ip, array $userAgent, array $uri, array $rdns = [], array $crawlerRanges = [], array $asn = []): array
    {
        $result = AccessList::compile(['ip' => $ip, 'user_agent' => $userAgent, 'uri' => $uri, 'rdns' => $rdns, 'asn' => $asn]);
        if ($crawlerRanges !== [] && array_diff(self::RANGE_NAMES, $result['section']['rdns']) === []) {
            $result['section']['crawler_ip'] = IpNetworks::compile($crawlerRanges)['compiled'];
        }

        return $result;
    }

    /** @param array<string, mixed> $section */
    public static function fromSection(array $section, ?Crawlers $crawlers = null): self
    {
        return new self(
            AccessList::fromSection($section),
            isset($section['crawler_ip']) ? IpNetworks::fromCompiled($section['crawler_ip']) : null,
            $crawlers,
        );
    }

    public function check(Request $request, ErrorCounter $errors, ?GeoIp $geo = null): ?Decision
    {
        if ($this->list->ip($request->ip)) {
            return Decision::allow('whitelist', 'passed_whitelist', ['id' => 'ip']);
        }

        $pattern = $this->list->userAgent($request->userAgent, $errors);
        if ($pattern !== null) {
            return Decision::allow('whitelist', 'passed_whitelist', ['id' => 'ua', 'ua' => $pattern]);
        }

        $pattern = $this->list->uri($request->uri, $errors);
        if ($pattern !== null && !$request->hasDotSegment()) {
            return Decision::allow('whitelist', 'passed_whitelist', ['id' => 'uri', 'uri' => $pattern]);
        }

        if ($this->crawlerIp !== null && ($ip = Crawlers::address($request->ip)) !== null && $this->crawlerIp->contains($ip)) {
            return Decision::allow('whitelist', 'passed_whitelist', ['id' => 'crawler_ip']);
        }

        $suffix = $this->list->rdns($request->ip, $this->crawlers, $errors);
        if ($suffix !== null) {
            return Decision::allow('whitelist', 'passed_whitelist', ['id' => 'rdns', 'rdns' => $suffix]);
        }

        $asn = $this->list->asn($request->ip, $geo, $errors);
        if (\is_int($asn)) {
            return Decision::allow('whitelist', 'passed_whitelist', ['id' => 'asn', 'asn' => (string) $asn]);
        }

        return null;
    }
}
