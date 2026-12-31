<?php

declare(strict_types=1);

namespace Brama;

final class BlockPage
{
    private const DEFAULT_SOLUTION = 'Please try again in a few minutes';

    private const TEXTS = [
        401 => ['Unauthorized', 'This page requires authentication.'],
        403 => ['Forbidden', 'Access is forbidden to the requested page.'],
        405 => ['Method Not Allowed', 'This method is not permitted for the requested page.'],
        429 => ['Too Many Requests', 'Too many requests sent in a given amount of time, try again later.'],
    ];

    /** @param list<string> $headers */
    private function __construct(
        public readonly int $status,
        public readonly array $headers,
        public readonly string $body,
    ) {
    }

    public static function for(Decision $decision, string $incidentId, ?string $ip, int $time, string $authRealm = 'Restricted area'): self
    {
        $status = $decision->status;
        [$title, $text] = self::TEXTS[$status] ?? self::TEXTS[403];
        $nonce = bin2hex(random_bytes(16));
        $e = static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        $body = <<<HTML
            <!doctype html>
            <html lang="en">
            <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <meta name="robots" content="noindex, nofollow">
            <title>{$status} | {$e($title)}</title>
            <style nonce="{$nonce}">
            body{margin:0;font:16px/1.5 system-ui,sans-serif;color:#1f2328;background:#f6f8fa}
            main{max-width:36rem;margin:12vh auto;padding:0 1rem}
            h1{margin:0;font-size:3rem}
            code{font-size:.9em;word-break:break-all}
            .meta{margin-top:2rem;color:#59636e;font-size:.875rem}
            </style>
            </head>
            <body>
            <main>
            <h1>{$status}</h1>
            <p><strong>{$e($title)}</strong> (client-side error)</p>
            <p>{$e($text)}</p>
            <p>{$e(self::DEFAULT_SOLUTION)}</p>
            <p class="meta">Request ID: <code>{$e($incidentId)}</code><br>
            <code>{$e($ip ?? '')}</code><br>
            <code>{$e(gmdate('Y-m-d H:i:s', $time))} UTC</code></p>
            </main>
            </body>
            </html>

            HTML;

        return new self($status, [
            'Content-Type: text/html; charset=utf-8',
            'Cache-Control: no-cache, no-store, must-revalidate',
            "Content-Security-Policy: default-src 'none'; style-src 'nonce-{$nonce}'; frame-ancestors 'none'; base-uri 'none'; img-src data:; font-src data:; require-trusted-types-for 'script';",
            'X-Content-Type-Options: nosniff',
            'Referrer-Policy: no-referrer',
            ...($status === 405 && isset($decision->data['allow']) ? ['Allow: ' . $decision->data['allow']] : []),
            ...($decision->reason === BasicAuth::Failure->value || $decision->reason === BasicAuth::Prompt->value ? ["WWW-Authenticate: Basic realm=\"{$authRealm}\", charset=\"UTF-8\""] : []),
        ], $body);
    }

    public function send(): bool
    {
        if (headers_sent()) {
            return false;
        }

        header_remove('X-Powered-By');
        http_response_code($this->status);
        foreach ($this->headers as $header) {
            header($header);
        }
        echo $this->body;

        return true;
    }
}
