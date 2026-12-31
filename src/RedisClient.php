<?php

declare(strict_types=1);

namespace Brama;

final class RedisClient
{
    /** @var resource|null */
    private $socket = null;

    public function __construct(
        private readonly string $host,
        private readonly int $port,
        private readonly float $timeout,
        private readonly int $database = 0,
        private readonly ?string $password = null,
        private readonly ?string $username = null,
        private readonly bool $persistent = false,
    ) {
    }

    /** @throws StoreException */
    public function call(string|int ...$args): mixed
    {
        try {
            if ($this->socket === null) {
                $this->connect();
            }

            return $this->roundTrip($args);
        } catch (StoreException $e) {
            $this->close();
            throw $e;
        }
    }

    public function close(): void
    {
        if ($this->socket !== null) {
            @fclose($this->socket);
            $this->socket = null;
        }
    }

    /**
     * PHP keys persistent streams by the literal address, with no separate pool ID.
     * Use equivalent spellings distinct from the shop's ordinary socket address.
     * Never lend an authenticated connection to a request without AUTH, or a
     * selected database to a DB 0 request (which may lack SELECT permission).
     */
    private function persistentAddress(): ?string
    {
        $pool = 1 + ($this->password !== null ? 1 : 0) + ($this->database !== 0 ? 2 : 0);
        if (str_starts_with($this->host, '/')) {
            $path = str_repeat('/', 2 + $pool) . ltrim($this->host, '/');

            // Leave room for the terminating NUL even on systems with a 104-byte sun_path.
            return \strlen($path) < 104 ? 'unix://' . $path : null;
        }

        // TCP ports are decimal. Leading zeroes only change the stream key.
        return "tcp://{$this->host}:" . str_repeat('0', $pool) . $this->port;
    }

    private function connect(): void
    {
        $pool = $this->persistent ? $this->persistentAddress() : null;
        $address = $pool ?? (str_starts_with($this->host, '/') ? "unix://{$this->host}" : "tcp://{$this->host}:{$this->port}");
        $flags = STREAM_CLIENT_CONNECT | ($pool !== null ? STREAM_CLIENT_PERSISTENT : 0);
        $socket = @stream_socket_client($address, $errno, $error, $this->timeout, $flags);
        if ($socket === false) {
            throw new StoreException("Cannot connect to Redis at {$address}: {$error}");
        }

        $seconds = (int) $this->timeout;
        stream_set_timeout($socket, $seconds, (int) (($this->timeout - $seconds) * 1_000_000));
        $this->socket = $socket;

        // Reapply the current settings on checkout, even when the worker reused a socket.
        if ($this->password !== null) {
            $auth = $this->username === null ? ['AUTH', $this->password] : ['AUTH', $this->username, $this->password];
            if ($this->roundTrip($auth) !== 'OK') {
                throw new StoreException('Unexpected Redis AUTH reply');
            }
        }
        if ($this->database !== 0 && $this->roundTrip(['SELECT', $this->database]) !== 'OK') {
            throw new StoreException('Unexpected Redis SELECT reply');
        }
    }

    /** @param list<string|int> $args */
    private function roundTrip(array $args): mixed
    {
        $command = '*' . \count($args) . "\r\n";
        foreach ($args as $arg) {
            $arg = (string) $arg;
            $command .= '$' . \strlen($arg) . "\r\n" . $arg . "\r\n";
        }

        for ($written = 0; $written < \strlen($command); $written += $sent) {
            $sent = @fwrite($this->socket, substr($command, $written));
            if ($sent === false || $sent === 0) {
                $this->failIfTimedOut();
                throw new StoreException('Cannot write to Redis');
            }
        }

        return $this->readReply();
    }

    private function readReply(): mixed
    {
        $line = @fgets($this->socket);
        if ($line === false || !str_ends_with($line, "\r\n")) {
            $this->failIfTimedOut();
            throw new StoreException('Redis closed the connection');
        }

        $payload = substr($line, 1, -2);

        return match ($line[0]) {
            '+' => $payload,
            '-' => throw new StoreException("Redis error: {$payload}", StoreException::REPLIED),
            ':' => (int) $payload,
            '$' => $payload === '-1' ? null : substr($this->readExactly((int) $payload + 2), 0, -2),
            '*' => $payload === '-1' ? null : $this->readArray((int) $payload),
            default => throw new StoreException('Unexpected reply from Redis'),
        };
    }

    /** @return list<mixed> */
    private function readArray(int $count): array
    {
        $items = [];
        for ($i = 0; $i < $count; $i++) {
            $items[] = $this->readReply();
        }

        return $items;
    }

    /** fread on a socket may return less than asked for. */
    private function readExactly(int $length): string
    {
        $data = '';
        while (\strlen($data) < $length) {
            $chunk = @fread($this->socket, $length - \strlen($data));
            if ($chunk === false || $chunk === '') {
                $this->failIfTimedOut();
                throw new StoreException('Redis closed the connection mid-reply');
            }
            $data .= $chunk;
        }

        return $data;
    }

    private function failIfTimedOut(): void
    {
        if (stream_get_meta_data($this->socket)['timed_out'] ?? false) {
            throw new StoreException('Redis did not answer in time');
        }
    }
}
