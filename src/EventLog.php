<?php

declare(strict_types=1);

namespace Brama;

final class EventLog
{
    public const CAP = 16 * 1024 * 1024;

    /** BunkerWeb's BAD_BEHAVIOR_REPORT_MAX_STRING_SIZE default, the cut marker included. */
    public const FIELD_MAX = 512;

    /** No host name is longer. A host of FIELD_MAX bytes could push a line past LINE_MAX. */
    private const HOST_MAX = 255;

    public const LINE_MAX = 32 * 1024;

    private const MARKER = '...';

    /** The event log, anonymising IPs if the rules say so. */
    public static function fromRules(Rules $rules, Paths $paths, ?GeoIp $geo = null): self
    {
        $databases = $rules->section('databases');

        return new self(
            $paths->eventLog(),
            ($rules->section('event_log')['anonymize_ip'] ?? false) === true,
            geo: $geo ?? ($databases === null ? null : new GeoIp($paths, $databases)),
        );
    }

    public function __construct(
        private readonly string $file,
        private readonly bool $anonymizeIp = false,
        private readonly int $cap = self::CAP,
        private readonly ?GeoIp $geo = null,
    ) {
    }

    public function record(Request $request, Decision $decision, int $status, SecurityMode $mode, string $id, int $time, ErrorCounter $errors): void
    {
        $line = $this->line($request, $decision, $status, $mode, $id, $time, $errors);
        if ($line === null || \strlen($line) > self::LINE_MAX) {
            $errors->increment('event_log_failed');

            return;
        }

        $file = @fopen($this->file, 'a');
        if ($file === false) {
            $errors->increment('event_log_failed');

            return;
        }

        try {
            $full = $this->cap - self::LINE_MAX;
            if ((fstat($file)['size'] ?? 0) > $full) {
                return;
            }
            $size = flock($file, LOCK_EX) ? fstat($file)['size'] ?? null : null;
            if ($size === null) {
                $errors->increment('event_log_failed');

                return;
            }
            if ($size > $full) {
                return;
            }
            if (@fwrite($file, $line) !== \strlen($line)) {
                @ftruncate($file, $size);
                $errors->increment('event_log_failed');
            } elseif ($size + \strlen($line) > $full) {
                $errors->increment('event_log_capped');
            }
        } finally {
            fclose($file);
        }
    }

    public static function anonymizeIp(string $ip): string
    {
        $binary = @inet_pton($ip);
        if ($binary === false) {
            return '';
        }
        if (\strlen($binary) === 16 && str_starts_with($binary, "\0\0\0\0\0\0\0\0\0\0\xFF\xFF")) {
            $binary = substr($binary, 12);
        }

        $kept = match (true) {
            \strlen($binary) === 4 => 3,
            str_starts_with($binary, "\x20\x02") => 5,
            default => 6,
        };

        return (string) inet_ntop(str_pad(substr($binary, 0, $kept), \strlen($binary), "\0"));
    }

    /**
     * At most $max bytes, the "..." marker included, moved back so
     * that it does not split a UTF-8 character.
     */
    public static function cut(string $value, int $max = self::FIELD_MAX): string
    {
        if (\strlen($value) <= $max) {
            return $value;
        }

        $cut = $max - \strlen(self::MARKER);
        while ($cut > 0 && (\ord($value[$cut]) & 0xC0) === 0x80) {
            $cut--;
        }

        return substr($value, 0, $cut) . self::MARKER;
    }

    private function line(Request $request, Decision $decision, int $status, SecurityMode $mode, string $id, int $time, ErrorCounter $errors): ?string
    {
        $ip = $request->ip;
        if ($ip !== null) {
            $ip = self::cut($this->anonymizeIp ? self::anonymizeIp($ip) : $ip);
        }

        $data = $decision->data;
        if ($this->anonymizeIp) {
            unset($data['asn'], $data['rdns']);
            if (\in_array($decision->reason, ['blacklist.asn', 'blacklist.rdns'], true)) {
                $data['ip_anonymized'] = 'yes';
            }
        }
        $data = array_map(self::cut(...), $data);
        // Brama Cloud attributes only complete addresses to community lists.
        if ($decision->reason === 'blacklist' && ($data['id'] ?? null) === 'ip') {
            $data['ip_anonymized'] = $this->anonymizeIp ? 'yes' : 'no';
        }

        $geo = $this->geo?->eventFields($request->ip, $this->anonymizeIp, $errors) ?? [];
        $line = json_encode([
            'id' => $id,
            'date' => $time,
            'ip' => $ip,
            'method' => $request->method === null ? null : self::cut($request->method),
            'host' => $request->host === null ? null : self::cut($request->host, self::HOST_MAX),
            'url' => $request->requestUri === null ? null : self::cut($request->requestUri),
            'status' => $status,
            'user_agent' => self::cut($request->userAgent ?? ''),
            'reason' => $decision->reason,
            'data' => (object) $data,
            'security_mode' => $mode->value,
        ] + $geo, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);

        return $line === false ? null : $line . "\n";
    }
}
