<?php

declare(strict_types=1);

namespace Brama;

final class Greylist
{
    public function __construct(
        private readonly AccessList $list,
        private readonly ?Crawlers $crawlers,
    ) {
    }

    public function check(Request $request, ErrorCounter $errors, ?GeoIp $geo): ?Decision
    {
        if ($this->list->ip($request->ip)
            || $this->list->userAgent($request->userAgent, $errors) !== null
            || ($this->list->uri($request->uri, $errors) !== null && !$request->hasDotSegment())
            || $this->list->rdns($request->ip, $this->crawlers, $errors) !== null) {
            return null;
        }

        $asn = $this->list->asn($request->ip, $geo, $errors);
        if (\is_int($asn) || $asn === false || $this->list->isEmpty()) {
            return null;
        }

        return Decision::block('greylist', 'failed_greylist', ['id' => 'no_match']);
    }
}
