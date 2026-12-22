<?php

declare(strict_types=1);

namespace Brama;

final class ChallengePage
{
    private function __construct(
        public readonly int $status,
        private readonly string $body = '',
        public readonly ?string $location = null,
        private readonly ?ChallengeCookie $cookie = null,
        private readonly string $cookieName = ChallengeCookie::NAME,
        private readonly bool $inlineImage = false,
        private readonly ?string $scriptHash = null,
        private readonly bool $localImage = false,
        private readonly ?string $styleHash = null,
    ) {
    }

    public static function cookie(string $token, ChallengeCookie $probe, ChallengePresentation $presentation = new ChallengePresentation()): self
    {
        $field = ChallengeAttempt::FIELD;
        $token = self::escape($token);

        $message = $presentation->message('cookie_message');
        $continue = $presentation->message('continue');

        return self::render(200, $presentation, 'cookie_title', <<<HTML
            <p>{$message}</p>
            <form method="post">
              <input type="hidden" name="{$field}" value="{$token}">
              <button type="submit">{$continue}</button>
            </form>
            HTML, $probe);
    }

    public static function captcha(string $token, ChallengeCookie $probe, string $png, bool $incorrect, ChallengePresentation $presentation = new ChallengePresentation()): self
    {
        $field = ChallengeAttempt::FIELD;
        $answer = CaptchaChallenge::FIELD;
        $token = self::escape($token);
        $image = base64_encode($png);
        $message = $incorrect ? '<p role="alert">' . $presentation->message('captcha_incorrect') . '</p>' : '';
        $alt = $presentation->message('captcha_alt');
        $label = $presentation->message('captcha_label');
        $continue = $presentation->message('continue');

        return self::render($incorrect ? 400 : 200, $presentation, 'captcha_title', <<<HTML
            {$message}
            <form method="post">
              <input type="hidden" name="{$field}" value="{$token}">
              <p><img src="data:image/png;base64,{$image}" width="240" height="64" alt="{$alt}"></p>
              <label for="{$answer}">{$label}</label>
              <input type="text" name="{$answer}" id="{$answer}" required maxlength="6" autocomplete="off" autocapitalize="characters" spellcheck="false">
              <button type="submit">{$continue}</button>
            </form>
            HTML, $probe, inlineImage: true);
    }

    public static function javascript(string $token, ChallengeCookie $probe, int $solveTime, ChallengePresentation $presentation = new ChallengePresentation()): self
    {
        $field = ChallengeAttempt::FIELD;
        $answer = JavaScriptChallenge::FIELD;
        $prefix = self::escape(JavaScriptChallenge::prefix($token));
        $token = self::escape($token);
        $retry = self::retryForm($token, $presentation->message('retry_button'));
        $script = JavaScriptChallenge::SCRIPT;

        $pending = $presentation->message('javascript_pending');
        $disabled = $presentation->message('javascript_disabled');
        $expired = $presentation->message('javascript_expired');
        $failed = $presentation->message('javascript_failed');

        return self::render(200, $presentation, 'javascript_title', <<<HTML
            <p id="brama-proof-status" role="status" data-expired="{$expired}" data-failed="{$failed}">{$pending}</p>
            <noscript><p>{$disabled}</p></noscript>
            {$retry}
            <form id="brama-proof" method="post" data-prefix="{$prefix}" data-solve-seconds="{$solveTime}">
              <input type="hidden" name="{$field}" value="{$token}">
              <input type="hidden" name="{$answer}">
            </form>
            <script>{$script}</script>
            HTML, $probe, scriptHash: self::cspHash($script));
    }

    public static function retry(string $token, ChallengePresentation $presentation = new ChallengePresentation()): self
    {
        $form = self::retryForm(self::escape($token), $presentation->message('retry_button'));
        $message = $presentation->message('retry_message');

        return self::render(400, $presentation, 'retry_title', <<<HTML
            <p>{$message}</p>
            {$form}
            HTML);
    }

    private static function retryForm(string $escapedToken, string $label): string
    {
        $field = ChallengeAttempt::FIELD;
        $retry = ChallengeAttempt::RETRY;

        return <<<HTML
            <form method="post">
              <input type="hidden" name="{$field}" value="{$escapedToken}">
              <button name="{$retry}" value="1" type="submit">{$label}</button>
            </form>
            HTML;
    }

    public static function resume(string $location, ?ChallengeCookie $pass = null): self
    {
        return new self(303, location: $location, cookie: $pass);
    }

    public function send(): bool
    {
        if (headers_sent() || ($this->cookie !== null && !$this->cookie->send($this->cookieName))) {
            return false;
        }

        header_remove('X-Powered-By');
        http_response_code($this->status);
        // Magento's Varnish VCL strips Set-Cookie on GET responses with a positive TTL.
        header('Cache-Control: private, no-store, max-age=0');
        header('Referrer-Policy: no-referrer');
        header('X-Content-Type-Options: nosniff');
        if ($this->location !== null) {
            header('Location: ' . $this->location, true, $this->status);

            return true;
        }

        header('Content-Type: text/html; charset=utf-8');
        $csp = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
        if ($this->scriptHash !== null) {
            $csp .= "; script-src 'sha256-{$this->scriptHash}'";
        }
        if ($this->inlineImage || $this->localImage) {
            $csp .= '; img-src' . ($this->inlineImage ? ' data:' : '') . ($this->localImage ? " 'self'" : '');
        }
        if ($this->styleHash !== null) {
            $csp .= "; style-src 'sha256-{$this->styleHash}'";
        }
        header('Content-Security-Policy: ' . $csp);
        echo $this->body;

        return true;
    }

    private static function render(
        int $status,
        ChallengePresentation $presentation,
        string $heading,
        string $content,
        ?ChallengeCookie $probe = null,
        bool $inlineImage = false,
        ?string $scriptHash = null,
    ): self {
        $title = $presentation->message($heading);
        $language = self::escape($presentation->language);
        $name = self::escape($presentation->shopName);
        $logo = self::escape($presentation->logoPath);
        $brand = $name === '' ? '' : "<p>{$name}</p>";
        if ($logo !== '') {
            $brand = "<img class=\"brama-logo\" src=\"{$logo}\" alt=\"\" />" . $brand;
        }
        $css = 'main{overflow-wrap:anywhere}';
        if ($logo !== '') {
            $css .= '.brama-logo{max-inline-size:min(12rem,100%);max-block-size:5rem}';
        }
        if (preg_match('/^#[0-9a-fA-F]{6}$/D', $presentation->primaryColor) === 1) {
            $css .= "main{border-block-start:.35rem solid {$presentation->primaryColor};padding-block-start:.75rem}";
        }

        $body = <<<HTML
            <!doctype html>
            <html lang="{$language}">
            <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <meta name="robots" content="noindex, nofollow">
            <title>{$title}</title>
            <style>{$css}</style>
            </head>
            <body>
            <main>
            {$brand}
            <h1>{$title}</h1>
            {$content}
            </main>
            </body>
            </html>
            HTML;

        return new self(
            $status,
            $body,
            cookie: $probe,
            cookieName: ChallengeAttempt::COOKIE,
            inlineImage: $inlineImage,
            scriptHash: $scriptHash,
            localImage: $logo !== '',
            styleHash: self::cspHash($css),
        );
    }

    private static function cspHash(string $content): string
    {
        return base64_encode(hash('sha256', $content, true));
    }

    private static function escape(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
