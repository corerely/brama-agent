<?php

declare(strict_types=1);

namespace Brama;

final class Country
{
    /**
     * @param array<string, true> $allow
     * @param array<string, true> $block
     */
    public function __construct(private readonly array $allow, private readonly array $block)
    {
    }

    public function check(Request $request, ErrorCounter $errors, ?GeoIp $geo): ?Decision
    {
        $code = $geo?->country($request->ip, $errors);
        if ($code === null) {
            return null;
        }
        if ($this->allow !== []) {
            return isset($this->allow[$code])
                ? null
                : Decision::block('country', 'failed_country', ['id' => 'allow', 'country' => $code]);
        }

        return isset($this->block[$code])
            ? Decision::block('country', 'failed_country', ['id' => 'block', 'country' => $code])
            : null;
    }
}
