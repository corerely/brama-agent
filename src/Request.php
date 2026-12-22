<?php

declare(strict_types=1);

namespace Brama;

final class Request
{
    public function __construct(
        public readonly ?string $ip,
        public readonly ?string $userAgent,
        public readonly ?string $uri,
        public readonly ?string $invalidUri = null,
        public readonly ?string $method = null,
        public readonly ?string $requestUri = null,
        public readonly ?string $acceptLanguage = null,
    ) {
    }

    /**
     * Whether the target as sent has a "." or ".." path segment, plain or percent-encoded. nginx
     * resolves them in $uri, but PHP and the application get the target as sent: the $uri of
     * "/customer/account/loginPost/../../../paypal/ipn/" is "/paypal/ipn/", while Magento may
     * route it to the login. An allow rule by URI never matches such a target
     * (docs/spikes/D4.4-dot-segments.md). Not in BunkerWeb.
     */
    public function hasDotSegment(): bool
    {
        if ($this->requestUri === null) {
            return false;
        }
        $path = rawurldecode(substr($this->requestUri, 0, strcspn($this->requestUri, '?#')));

        return preg_match('#(^|/)\.\.?(/|$)#', $path) === 1;
    }

    /**
     * Whether a challenge can stand in for the response. As in BunkerWeb, no request header exempts
     * a request, because any client can send one. Unlike BunkerWeb, a POST goes on to the
     * application: a challenge would lose the form, such as a checkout.
     */
    public function canBeChallenged(): bool
    {
        return $this->method !== 'POST' && $this->uri !== null;
    }

    /** @param array<string, mixed> $server */
    public static function fromServer(array $server, RealIp $realIp, ErrorCounter $errors): self
    {
        $userAgent = $server['HTTP_USER_AGENT'] ?? null;
        $method = $server['REQUEST_METHOD'] ?? null;
        $language = $server['HTTP_ACCEPT_LANGUAGE'] ?? null;

        $uri = null;
        $invalidUri = null;
        $target = $server['REQUEST_URI'] ?? null;
        if (\is_string($target)) {
            $uri = NginxUri::fromRequestTarget($target);
            if ($uri === null) {
                $invalidUri = substr($target, 0, strcspn($target, '?#'));
                $errors->increment('uri_invalid');
            }
        }

        return new self(
            $realIp->clientIp($server),
            \is_string($userAgent) ? $userAgent : null,
            $uri,
            $invalidUri ?: null,
            \is_string($method) ? $method : null,
            \is_string($target) ? $target : null,
            \is_string($language) ? $language : null,
        );
    }
}
