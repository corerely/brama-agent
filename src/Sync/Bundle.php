<?php

declare(strict_types=1);

namespace Brama\Sync;

use Brama\SigningKeys;

/**
 * A bundle whose envelope verified: its key ID is a trusted key's and the payload's, and the
 * Ed25519 signature holds over the payload's bytes exactly as received. Whether it is fresh
 * enough to accept is a separate question, refusal().
 */
final class Bundle
{
    /**
     * @param array<string, mixed> $settings
     * @param array<string, list<string>> $lists entries by kind, such as IP
     * @param list<array{ip: string, time: int}> $unbans Brama Cloud's unban requests (ADR 0008)
     * @param array<mixed> $databases database manifests keyed by kind
     */
    private function __construct(
        public readonly string $envelope,
        public readonly string $payload,
        public readonly int $version,
        public readonly int $issuedAt,
        public readonly int $expiresAt,
        public readonly array $settings,
        public readonly array $lists,
        public readonly array $unbans,
        public readonly ?string $challengeSessionKey,
        public readonly array $databases,
        public readonly bool $hasDatabases,
        public readonly array $basicAuthUsers,
    ) {
    }

    /**
     * The keys built into the engine (SigningKeys.php), by key ID. A placeholder is no key.
     *
     * @return array<string, string> raw Ed25519 public keys by key ID
     */
    public static function builtInKeys(): array
    {
        $keys = [];
        foreach ([[SigningKeys::CURRENT_KID, SigningKeys::CURRENT_KEY], [SigningKeys::NEXT_KID, SigningKeys::NEXT_KEY]] as [$kid, $key]) {
            $raw = base64_decode($key, true);
            if (\is_string($raw) && \strlen($raw) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                $keys[$kid] = $raw;
            }
        }

        return $keys;
    }

    /**
     * @param array<string, string> $trustedKeys raw Ed25519 public keys by key ID
     * @throws SyncFailed
     */
    public static function verify(string $envelope, array $trustedKeys): self
    {
        if (!\function_exists('sodium_crypto_sign_verify_detached')) {
            throw new SyncFailed('PHP has no sodium extension, so the bundle\'s signature cannot be checked');
        }
        $outer = json_decode($envelope, true);
        if (!\is_array($outer) || !\is_string($outer['kid'] ?? null) || !\is_string($outer['sig'] ?? null) || !\is_string($outer['payload'] ?? null)) {
            throw new SyncFailed('The bundle is not an envelope of kid, sig and payload');
        }
        $key = $trustedKeys[$outer['kid']] ?? null;
        if (!\is_string($key) || \strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            // The key ID is unchecked input bound for sync.json and the terminal: name it only if it looks like one.
            $named = preg_match('/^[A-Za-z0-9._-]{1,64}$/D', $outer['kid']) === 1 ? "key {$outer['kid']}" : 'a key';
            throw new SyncFailed("The bundle is signed with {$named}, which the engine does not trust");
        }
        $signature = base64_decode($outer['sig'], true);
        if (!\is_string($signature) || \strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES
            || !sodium_crypto_sign_verify_detached($signature, $outer['payload'], $key)) {
            throw new SyncFailed('The bundle\'s signature does not verify');
        }

        $payload = json_decode($outer['payload'], true);
        if (!\is_array($payload)) {
            throw new SyncFailed('The bundle\'s payload is not JSON');
        }
        if (($payload['kid'] ?? null) !== $outer['kid']) {
            throw new SyncFailed('The bundle\'s payload names another key than its envelope');
        }
        foreach (['version', 'issued_at', 'expires_at'] as $field) {
            if (!\is_int($payload[$field] ?? null)) {
                throw new SyncFailed("The bundle has no {$field}");
            }
        }
        if (!\is_array($payload['settings'] ?? null) || !\is_array($payload['lists'] ?? null)) {
            throw new SyncFailed('The bundle has no settings or lists');
        }
        foreach ($payload['lists'] as $kind => $entries) {
            if (!\is_array($entries) || !array_is_list($entries) || array_filter($entries, 'is_string') !== $entries) {
                throw new SyncFailed("The bundle's {$kind} list is not a list of strings");
            }
        }

        $sessionKey = $payload['challenge_session_key'] ?? null;
        if (array_key_exists('challenge_session_key', $payload) &&
            (!\is_string($sessionKey) || preg_match('/^[a-f0-9]{64}$/D', $sessionKey) !== 1)) {
            throw new SyncFailed('The bundle has an invalid challenge session key');
        }

        $basicAuthUsers = $payload['basic_auth_users'] ?? [];
        if (!\is_array($basicAuthUsers) || !array_is_list($basicAuthUsers)) {
            throw new SyncFailed('The bundle has an invalid Basic Auth user list');
        }
        $users = [];
        foreach ($basicAuthUsers as $entry) {
            if (!\is_array($entry) || !\is_string($entry['username'] ?? null) || !\is_string($entry['hash'] ?? null)
                || preg_match('/^[A-Za-z0-9_.@-]{1,64}$/D', $entry['username']) !== 1
                || preg_match('/^\$2y\$\d{2}\$[.\/A-Za-z0-9]{53}$/D', $entry['hash']) !== 1
                || isset($users[$entry['username']])) {
                throw new SyncFailed('The bundle has an invalid Basic Auth user');
            }
            $users[$entry['username']] = $entry['hash'];
        }

        return new self(
            $envelope,
            $outer['payload'],
            $payload['version'],
            $payload['issued_at'],
            $payload['expires_at'],
            $payload['settings'],
            $payload['lists'],
            self::unbans($payload['unbans'] ?? []),
            $sessionKey,
            \is_array($payload['databases'] ?? null) ? $payload['databases'] : [],
            array_key_exists('databases', $payload),
            $users,
        );
    }

    /**
     * The well-formed unbans: a bad entry is left out on its own, and unbans that are not a list
     * are none, so a bad unban never holds back the policy. A bundle from before ADR 0008 has none.
     *
     * @return list<array{ip: string, time: int}>
     */
    private static function unbans(mixed $unbans): array
    {
        if (!\is_array($unbans) || !array_is_list($unbans)) {
            return [];
        }

        return array_values(array_filter(
            $unbans,
            static fn (mixed $unban): bool => \is_array($unban) && \is_string($unban['ip'] ?? null) && \is_int($unban['time'] ?? null),
        ));
    }

    /**
     * Why this newly fetched bundle cannot replace the stored one, or null to accept it. A
     * bundle is never older than the stored one (ADR 0002); one issued at the same second must
     * be the same bundle, which is checked only when the stored payload's hash is known. An
     * issued_at ahead of the clock is accepted.
     *
     * @param int|null $storedIssuedAt null when nothing is stored
     * @param string|null $storedPayloadSha256 null when it is not known
     */
    public function refusal(?int $storedIssuedAt, ?string $storedPayloadSha256, int $now): ?string
    {
        if ($this->expiresAt <= $now) {
            return 'The bundle expired at ' . gmdate('Y-m-d H:i:s', $this->expiresAt) . ' UTC';
        }
        if ($storedIssuedAt === null) {
            return null;
        }
        if ($this->issuedAt < $storedIssuedAt) {
            return "The bundle was issued at {$this->issuedAt}, before the stored one ({$storedIssuedAt})";
        }
        if ($this->issuedAt === $storedIssuedAt && $storedPayloadSha256 !== null && !hash_equals($storedPayloadSha256, $this->payloadSha256())) {
            return "The bundle was issued at the same second as the stored one ({$storedIssuedAt}) but differs from it";
        }

        return null;
    }

    public function payloadSha256(): string
    {
        return hash('sha256', $this->payload);
    }
}
