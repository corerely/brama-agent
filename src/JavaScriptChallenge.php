<?php

declare(strict_types=1);

namespace Brama;

final class JavaScriptChallenge
{
    public const FIELD = '__brama_pow';

    public const SCRIPT = <<<'JS'
        (async function () {
            const form = document.getElementById('brama-proof');
            const status = document.getElementById('brama-proof-status');
            const encode = new TextEncoder();
            const deadline = performance.now() + Number(form.dataset.solveSeconds) * 1000;
            try {
                for (let nonce = 0; nonce < 10000000000 && performance.now() < deadline; nonce++) {
                    const input = encode.encode(form.dataset.prefix + nonce);
                    const digest = new DataView(await crypto.subtle.digest('SHA-256', input));
                    if (digest.getUint16(0) === 0) {
                        form.elements.__brama_pow.value = String(nonce);
                        form.submit();
                        return;
                    }
                }
                status.textContent = status.dataset.expired;
            } catch {
                status.textContent = status.dataset.failed;
            }
        }());
        JS;

    public static function prefix(string $token): string
    {
        // The MAC from the signed attempt supplies a public prefix bound to its site, URL and probe.
        return substr($token, -64);
    }

    public static function accepts(string $token, ?string $nonce): bool
    {
        return $nonce !== null
            && preg_match('/^(?:0|[1-9][0-9]{0,9})$/D', $nonce) === 1
            && str_starts_with(hash('sha256', self::prefix($token) . $nonce, true), "\0\0");
    }
}
