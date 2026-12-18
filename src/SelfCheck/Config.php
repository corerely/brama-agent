<?php

declare(strict_types=1);

namespace Brama\SelfCheck;

use Brama\LocalSettings;

final class Config
{
    /** @param list<string> $urls */
    private function __construct(public readonly array $urls, public readonly ?string $connectTo)
    {
    }

    /**
     * The URLs to check, from SELF_CHECK_URLS and SELF_CHECK_CONNECT_TO in local settings.
     *
     * @param \Closure(): LocalSettings $localSettings
     * @throws NotChecked
     */
    public static function load(\Closure $localSettings): self
    {
        try {
            $local = $localSettings();
        } catch (\RuntimeException $e) {
            throw new NotChecked($e->getMessage());
        }
        if ($local->selfCheckUrls === []) {
            throw new NotChecked("SELF_CHECK_URLS in {$local->source} is empty; it names the URLs to check");
        }

        return new self($local->selfCheckUrls, $local->selfCheckConnectTo);
    }
}
