<?php

declare(strict_types=1);

namespace Brama;

final class Agent
{
    private bool $redirectSent = false;
    private bool $challengeSent = false;
    private bool $protectedPage = false;
    /** @var array<string, array<string, true>> */
    private array $features = [];
    private ?Decision $deliveryRefusal = null;
    private ?string $deliveryIncidentId = null;

    private function __construct(
        private readonly Firewall $firewall,
        private readonly Request $request,
        private readonly ErrorCounter $errors,
        private readonly EventLog $events,
        private readonly Stats $stats,
        public readonly SecurityMode $mode,
        public readonly ?Decision $decision,
        public readonly ?string $incidentId,
        private readonly int $time,
        private readonly ?Decision $observation,
        private readonly ChallengePage|ChallengeCookie|null $challenge,
        private readonly ?ChallengeReport $challengeReport,
        private readonly bool $unchargedSubmission,
        private readonly ?Decision $challengeMethodRefusal,
        /** @var array<string, mixed>|null */
        private readonly ?array $antibot,
        private readonly CounterStore $store,
        private readonly PageLoads $pageLoads,
        /** Whether the request reached antibot, and did not answer a challenge. */
        private readonly bool $reachedAntibot,
        /** Null while no host name suffix is listed. */
        private readonly ?Crawlers $crawlers,
        private readonly bool $firewallAllowed,
        private readonly ?BasicAuth $basicAuth,
        private readonly string $basicAuthRealm,
        /** @var array<string, array{value: string, replace: bool}> */
        private readonly array $responseHeaders,
        private readonly array $responseEdits,
        private readonly array $redirects,
        private readonly ?CorsRequest $cors,
    ) {
    }

    /**
     * @param array<string, mixed> $server
     * @param array<string, mixed> $form
     * @param array<string, mixed> $cookies
     */
    public static function run(
        Paths $paths,
        ErrorCounter $errors,
        ?CounterStore $store,
        array $server,
        array $form = [],
        array $cookies = [],
    ): ?self {
        if (is_file($paths->killSwitch())) {
            return null;
        }

        $rules = Rules::load($paths);
        if ($rules instanceof RulesError) {
            $errors->increment($rules->value);

            return null;
        }

        $store ??= CounterStores::choose(RedisStore::fromRules($rules, $paths), $paths, $errors);
        $request = Request::fromServer($server, RealIp::fromSection($rules->section('real_ip')), $errors);
        $crawlers = Crawlers::fromRules($paths, $rules, $store);
        $geo = new GeoIp($paths, $rules->section('databases') ?? []);
        $firewall = Firewall::fromRules($rules, $store, $crawlers, $geo);

        $now = time();
        $host = $server['HTTP_HOST'] ?? '';
        // The original page request already used a hit. Still enforce the rate window
        // before evaluating the answer, and charge the POST if it reaches the application.
        $methodPolicy = $rules->section('allowed_methods');
        $verifiedAnswer = isset($form[ChallengeAttempt::FIELD]) && ($methodPolicy !== null || $rules->section('limit') !== null) && Guard::run(
            static fn (): bool => ChallengeGate::authenticatesAnswer($rules, $request, $host, $form, $cookies, $now),
        ) === true;
        $submission = $verifiedAnswer && $rules->section('limit') !== null;
        $decision = $firewall->decide($request, $errors, recordHit: !$submission);
        $firewallAllowed = $decision?->blocks === false;
        $cors = CorsRequest::evaluate($rules->section('cors') ?? [], $request, $server, $decision?->blocks === true);
        $validPreflight = $cors?->preflight === true;
        $basicAuth = null;
        $auth = $rules->section('basic_auth');
        if (!$validPreflight && $decision?->blocks !== true && $auth !== null) {
            $basicAuth = BasicAuth::check($auth, $server, $request, $errors);
            $decision = $basicAuth?->denial() ?? $decision;
        }
        $challengeMethodRefusal = null;
        if (!$validPreflight && $methodPolicy !== null && $decision?->blocks !== true) {
            $methodRefusal = AllowedMethods::check($methodPolicy, $request);
            if ($methodRefusal !== null) {
                if ($verifiedAnswer && $decision === null) {
                    $challengeMethodRefusal = $methodRefusal;
                } else {
                    $decision = $methodRefusal;
                }
            }
        }
        if ($decision === null && $cors?->deniesOrigin === true) {
            $decision = Decision::block('cors_origin', 'cors_origin', []);
        }
        $passedChecks = $decision === null && !$validPreflight;
        $challenge = null;
        $challengeReport = null;
        if ($passedChecks && ($rules->section('antibot') !== null
            || ($form !== [] && isset($form[ChallengeAttempt::FIELD])))) {
            $challengeReport = new ChallengeReport();
            // Aggregate windows share a hot key across workers. Use the locked file store
            // without Redis, since APCu's sliding update is a separate fetch and write.
            $aggregateStore = $store instanceof ApcuStore ? new FileStore($paths->countersDir()) : $store;
            $challenge = Guard::run(
                static fn () => ChallengeGate::evaluate($rules, $request, $host, $form, $cookies, $aggregateStore, $errors, $now, $firewall, $challengeReport, $store),
                static function () use ($errors, $challengeReport): void {
                    $errors->increment('challenge_failed');
                    $challengeReport->error();
                },
            );
        }
        if ($challengeMethodRefusal !== null && !$challenge instanceof ChallengePage && !$challenge instanceof Decision) {
            $decision = $challengeMethodRefusal;
            $challenge = null;
        }
        if ($submission && $decision === null && $challenge === null) {
            $decision = $firewall->limit($request, $errors);
        }
        $observation = null;
        if ($challenge instanceof Decision) {
            if ($challenge->blocks) {
                $decision = $challenge;
            } else {
                $observation = $challenge;
            }
            $challenge = null;
        }

        return new self(
            $firewall,
            $request,
            $errors,
            EventLog::fromRules($rules, $paths, $geo),
            new Stats($paths->statsLog()),
            $rules->mode,
            $decision,
            ($decision?->blocks === true || $observation !== null) ? bin2hex(random_bytes(16)) : null,
            $now,
            $observation,
            $challenge,
            $challengeReport,
            $submission,
            $challengeMethodRefusal,
            $rules->section('antibot'),
            $store,
            new PageLoads($paths->pageLoadsLog()),
            $passedChecks && $challengeReport?->answer !== true,
            $crawlers,
            $firewallAllowed,
            $basicAuth,
            $auth['realm'] ?? 'Restricted area',
            $rules->section('response_headers') ?? [],
            $rules->section('response_edits') ?? [],
            $rules->section('redirect') ?? [],
            $cors,
        );
    }

    public function watchResponseHeaders(): void
    {
        if ($this->cors?->preflight === true && $this->mode === SecurityMode::Block) {
            return;
        }
        // An empty response can first send headers during shutdown, after autoloading stops.
        if ($this->responseHeaders !== []) {
            class_exists(ResponseHeaders::class);
        }
        if ($this->responseEdits !== []) {
            class_exists(ResponseEdits::class);
            if (isset($this->responseEdits['RESPONSE_COOKIE_ATTRIBUTES'])) {
                class_exists(ChallengeCookie::class);
                class_exists(ChallengeAttempt::class);
            }
        }
        if ($this->responseHeaders !== [] || $this->responseEdits !== [] || $this->cors !== null) {
            header_register_callback(fn () => Guard::run(
                fn () => $this->applyResponseHeaders(),
                fn () => $this->errors->increment('agent_failed'),
            ));
        }
    }

    private function applyResponseHeaders(): void
    {
        $managed = $this->responseHeaders !== []
            && ResponseHeaders::apply($this->responseHeaders, $this->mode, $this->protectedPage, $this->request->https);
        $custom = !$this->protectedPage && !$this->redirectSent && $this->responseEdits !== []
            && ResponseEdits::apply($this->responseEdits, $this->mode);
        if ($managed || $custom) {
            $this->recordFeature('headers', 'change');
        }
        if ($this->cors?->apply($this->mode) && !$this->cors->preflight) {
            $this->recordFeature('cors', 'change');
        }
    }

    public function recordFeature(string $feature, string $activity): void
    {
        if (!isset($this->features[$feature][$activity])) {
            $this->stats->recordFeature($this->mode, $feature, $activity, $this->time, $this->errors);
            $this->features[$feature][$activity] = true;
        }
    }

    public function sendBlockPage(BlockPage $page): bool
    {
        $this->protectedPage = true;
        $sent = false;
        try {
            return $sent = $page->send();
        } finally {
            $this->protectedPage = $sent;
        }
    }

    public function block(): ?Decision
    {
        $decision = $this->decision ?? $this->deliveryRefusal;

        return $this->mode === SecurityMode::Block && $decision?->blocks === true ? $decision : null;
    }

    public function blockPage(): ?BlockPage
    {
        $block = $this->block();

        return $block === null ? null : BlockPage::for($block, (string) ($this->incidentId ?? $this->deliveryIncidentId), $this->request->ip, $this->time, $this->basicAuthRealm);
    }

    public function sendChallenge(): bool
    {
        if ($this->challenge === null) {
            return false;
        }

        $this->protectedPage = $this->challenge instanceof ChallengePage;
        $sent = Guard::run(fn (): bool => $this->challenge->send());
        if ($sent !== true) {
            $this->protectedPage = false;
            $this->errors->increment('challenge_failed');
            $this->challengeReport?->error();
            if ($this->challengeMethodRefusal !== null) {
                $this->deliveryRefusal = $this->challengeMethodRefusal;
                $this->deliveryIncidentId = bin2hex(random_bytes(16));
            } elseif ($this->unchargedSubmission && $this->challenge instanceof ChallengePage) {
                $this->deliveryRefusal = $this->firewall->limit($this->request, $this->errors);
                if ($this->deliveryRefusal !== null) {
                    $this->deliveryIncidentId = bin2hex(random_bytes(16));
                }
            }

            return false;
        }
        $this->challengeReport?->delivered();
        $this->challengeSent = $this->challenge instanceof ChallengePage;

        return $this->challengeSent;
    }

    public function sendPreflight(): bool
    {
        if ($this->cors?->preflight !== true || $this->mode !== SecurityMode::Block || headers_sent()) {
            return false;
        }
        $this->applyResponseHeaders();
        http_response_code(204);

        return true;
    }

    public function sendRedirect(): bool
    {
        if (($this->decision ?? $this->deliveryRefusal)?->blocks === true
            || $this->observation !== null || $this->challenge instanceof ChallengePage) {
            return false;
        }
        $redirect = Redirect::match($this->redirects, $this->request, $this->errors);
        if ($redirect === null) {
            return false;
        }
        if ($this->mode === SecurityMode::Detect) {
            $this->recordFeature('redirect', 'matched');

            return false;
        }
        if (headers_sent()) {
            $this->errors->increment('redirect_failed');

            return false;
        }
        header('Location: ' . $redirect['to'], true, $redirect['status']);
        $this->recordFeature('redirect', 'matched');
        $this->redirectSent = true;

        return true;
    }

    public function afterResponse(int $status, ?int $now = null): void
    {
        $decision = $this->decision ?? $this->deliveryRefusal;
        $outcome = $decision ?? $this->observation;
        if ($outcome?->reason === 'method_not_allowed') {
            $this->recordFeature('methods', 'rejected');
        }
        if ($this->cors?->preflight === true) {
            $this->recordFeature('cors', 'preflight');
        }
        $this->stats->record($this->mode, $outcome, $now ?? time(), $this->errors);
        if ($this->basicAuth === BasicAuth::Success || $this->basicAuth === BasicAuth::Failure) {
            $this->stats->recordFeature(
                $this->mode,
                'basic_auth',
                $this->basicAuth === BasicAuth::Success ? 'success' : 'failure',
                $now ?? time(),
                $this->errors,
            );
        }
        Guard::run(
            fn () => $this->queueCrawler($outcome, $now ?? time()),
            fn () => $this->errors->increment('crawlers_failed'),
        );

        // A challenged or refused page load counts too: the user agent signal would otherwise end
        // a burst by challenging it.
        if ($this->reachedAntibot && isset($this->antibot['automatic']) && Antibot::fromSection($this->antibot)->isPageLoad($this->request, $this->errors)) {
            $this->pageLoads->record($this->request->userAgent, $now ?? time(), $this->errors);
        }

        if ($outcome?->blocks === true || $this->observation !== null) {
            $this->events->record($this->request, $outcome, $status, $this->mode, (string) ($this->incidentId ?? $this->deliveryIncidentId), $this->time, $this->errors);
        }

        foreach ($this->challengeReport?->outcomes() ?? [] as $challengeOutcome) {
            $this->events->record($this->request, $challengeOutcome, $status, $this->mode, bin2hex(random_bytes(16)), $this->time, $this->errors);
        }

        if (!$this->challengeSent && !$this->redirectSent && !($this->cors?->preflight === true && $this->mode === SecurityMode::Block)) {
            $basicAuthPromptSent = $this->basicAuth === BasicAuth::Prompt && $this->mode === SecurityMode::Block && $status === 401;
            if (!$this->firewallAllowed && !$basicAuthPromptSent) {
                $behaviorStatus = $this->basicAuth === BasicAuth::Failure ? 401 : $status;
                $this->firewall->afterResponse($this->request, $decision, $behaviorStatus, $this->errors);
            }
            if ($decision === null && isset($this->antibot['automatic'])) {
                Antibot::fromSection($this->antibot)->countResponse($this->request, $status, $this->store, $this->errors, $this->time);
            }
        }
    }

    private function queueCrawler(?Decision $outcome, int $now): void
    {
        // A client the whitelist let through needs no check, except to renew its verified name.
        if ($outcome?->reason === 'whitelist' && $outcome->data['id'] !== 'rdns') {
            return;
        }
        $refused = $outcome?->blocks === true || $this->observation !== null || $this->challengeSent;
        $this->crawlers?->queue($this->request, $refused, $now, $this->errors);
    }
}
