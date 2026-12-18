<?php

declare(strict_types=1);

namespace Brama\SelfCheck;

final class Answer
{
    private const BLOCK_PAGE = '#Request ID: <code>([0-9a-f]{32})</code>#';

    private function __construct(
        public readonly ?int $status,
        public readonly int $bytes,
        public readonly ?string $error,
        public readonly ?string $requestId,
    ) {
    }

    public static function received(int $status, string $body): self
    {
        $requestId = $status >= 400 && preg_match(self::BLOCK_PAGE, $body, $match) === 1 ? $match[1] : null;

        return new self($status, \strlen($body), null, $requestId);
    }

    public static function failed(string $error): self
    {
        return new self(null, 0, $error, null);
    }

    /**
     * Any status below 400 passes, so a redirect does, except a 200 with nothing in it: that is
     * what PHP answers when code before the application calls exit, such as a broken rules file.
     */
    public function passed(): bool
    {
        return $this->status !== null && $this->status >= 200 && $this->status < 400
            && !($this->status === 200 && $this->bytes === 0);
    }

    public function describe(): string
    {
        return match (true) {
            $this->status === null => "no answer ({$this->error})",
            $this->requestId !== null => "{$this->status} from the agent's block page, request ID {$this->requestId}",
            $this->status === 200 && $this->bytes === 0 => '200 with an empty body',
            default => (string) $this->status,
        };
    }

    /** @return array<string, int|string|null> */
    public function toArray(): array
    {
        return array_filter(
            ['status' => $this->status, 'bytes' => $this->bytes, 'error' => $this->error, 'request_id' => $this->requestId],
            static fn (int|string|null $value): bool => $value !== null,
        );
    }
}
