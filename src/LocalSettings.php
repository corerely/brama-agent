<?php

declare(strict_types=1);

namespace Brama;

/**
 * What belongs to one server rather than to the site's policy. Never read on the request path:
 * sync compiles the trusted proxies and the counter store's connection into the rules file.
 * Sync, ship and the self-check take it from their caller. bin/brama fills it from local.env in
 * the data directory; the Magento module fills it from env.php.
 */
final class LocalSettings
{
    public const MAX_SELF_CHECK_URLS = 5;

    /** Every key, with the default of those that have one. bin/magento brama:config lists them. */
    public const DEFAULTS = [
        'BRAMA_CLOUD_URL' => '',
        'SITE_KEY' => '',
        'USE_REAL_IP' => 'no',
        'REAL_IP_FROM' => '192.168.0.0/16 172.16.0.0/12 10.0.0.0/8',
        'REAL_IP_HEADER' => 'X-Forwarded-For',
        'REAL_IP_RECURSIVE' => 'yes',
        'USE_REDIS' => 'no',
        'REDIS_HOST' => '',
        'REDIS_PORT' => '6379',
        // BunkerWeb defaults to 0. Required here, with REDIS_PREFIX: Magento's cache:flush
        // empties its whole cache database, and that is often 0.
        'REDIS_DATABASE' => '',
        'REDIS_PREFIX' => '',
        'REDIS_SSL' => 'no',
        'REDIS_TIMEOUT' => '50ms',
        'REDIS_USERNAME' => '',
        'REDIS_PASSWORD' => '',
        'SELF_CHECK_URLS' => '',
        'SELF_CHECK_CONNECT_TO' => '',
    ];

    /** HTTPS only, with no exception: the site key never crosses the network unencrypted. */
    private const URL = '#^https://[^/?\#\s@]+(/[^?\#\s]*)?$#D';

    /** Sent as a header, so printable ASCII with no space. */
    private const SITE_KEY = '/^[\x21-\x7E]+$/D';

    /** The status sends the self-check URLs to Brama Cloud, so no user or password. */
    private const SELF_CHECK_URL = '#^https?://[^/?\#\s@]+([/?][^\#\s]*)?$#Di';
    private const HOST_PORT = '/^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):([1-9][0-9]{0,4})$/D';

    /**
     * @param array<string, mixed>|null $realIp the rules file's real_ip section; null trusts no proxy
     * @param array<string, mixed>|null $redis the rules file's redis section; null uses no Redis
     * @param list<string> $selfCheckUrls empty when the shop is not checked
     * @param string $source where the settings were read, as messages name it
     * @throws \InvalidArgumentException
     */
    public function __construct(
        public readonly string $cloudUrl,
        public readonly string $siteKey,
        public readonly ?array $realIp = null,
        public readonly ?array $redis = null,
        public readonly array $selfCheckUrls = [],
        public readonly ?string $selfCheckConnectTo = null,
        public readonly string $source = 'local settings',
    ) {
        if (preg_match(self::URL, $cloudUrl) !== 1) {
            throw new \InvalidArgumentException('BRAMA_CLOUD_URL must be an https:// URL with no user, password or query');
        }
        if (preg_match(self::SITE_KEY, $siteKey) !== 1) {
            throw new \InvalidArgumentException('SITE_KEY is required, with no spaces');
        }
    }

    /**
     * local.env, which holds the site key and the Redis password, so it is refused when its
     * group or others can read it.
     *
     * @throws \RuntimeException
     */
    public static function load(string $file): self
    {
        $settings = EnvFile::loadPrivate($file, array_keys(self::DEFAULTS));
        try {
            return self::fromSettings($settings, $file);
        } catch (\InvalidArgumentException $e) {
            throw new \RuntimeException("{$file}: {$e->getMessage()}");
        }
    }

    /**
     * Any key left out takes its default; an unknown key is refused.
     *
     * @param array<string, string> $settings
     * @throws \InvalidArgumentException
     */
    public static function fromSettings(array $settings, string $source = 'local settings'): self
    {
        $unknown = array_diff_key($settings, self::DEFAULTS);
        if ($unknown !== []) {
            throw new \InvalidArgumentException('Unknown setting ' . array_key_first($unknown));
        }
        $settings += self::DEFAULTS;
        [$urls, $connectTo] = self::selfCheck($settings);

        return new self(
            rtrim($settings['BRAMA_CLOUD_URL'], '/'),
            $settings['SITE_KEY'],
            self::realIpSection($settings),
            self::redisSection($settings),
            $urls,
            $connectTo,
            $source,
        );
    }

    /**
     * How bin/brama reads local settings: from local.env in the data directory, each time the
     * loader is called.
     *
     * @return \Closure(): self throws \RuntimeException
     */
    public static function localEnv(Paths $paths): \Closure
    {
        return static fn (): self => self::load($paths->localSettings());
    }

    /**
     * Why bin/brama should not run here, or null: on a Magento install with no local.env, local
     * settings live in env.php and bin/magento brama:* reads them. The install is recognised as
     * the package in vendor/ of a directory with app/etc/env.php.
     */
    public static function magentoWithoutLocalEnv(Paths $paths, string $agentDir): ?string
    {
        $file = $paths->localSettings();
        if (file_exists($file) || !Paths::isPackage($agentDir) || !is_file(\dirname($agentDir, 3) . '/app/etc/env.php')) {
            return null;
        }

        return "{$file} is missing. On Magento, use bin/magento brama:* instead of bin/brama: its local settings are in app/etc/env.php";
    }

    /**
     * The sections of the rules file these settings make; one that is off is left out.
     *
     * @return array<string, array<string, mixed>>
     */
    public function sections(): array
    {
        return array_filter(['real_ip' => $this->realIp, 'redis' => $this->redis], static fn (?array $section): bool => $section !== null);
    }

    /**
     * @param array<string, string> $settings
     * @return array<string, mixed>|null
     */
    private static function realIpSection(array $settings): ?array
    {
        if (!self::yesNo($settings, 'USE_REAL_IP')) {
            return null;
        }

        $from = IpNetworks::compile(EnvFile::split($settings['REAL_IP_FROM']));
        if ($from['invalid'] !== []) {
            throw new \InvalidArgumentException('Invalid REAL_IP_FROM: ' . implode(' ', $from['invalid']));
        }
        // An empty REAL_IP_HEADER leaves out real_ip_header, so nginx uses its default.
        $section = [
            'from' => $from['compiled'],
            'header' => $settings['REAL_IP_HEADER'] === '' ? 'X-Real-IP' : $settings['REAL_IP_HEADER'],
            'recursive' => self::yesNo($settings, 'REAL_IP_RECURSIVE'),
        ];
        RealIp::fromSection($section);

        return $section;
    }

    /**
     * @param array<string, string> $settings
     * @return array<string, mixed>|null
     */
    private static function redisSection(array $settings): ?array
    {
        if (!self::yesNo($settings, 'USE_REDIS')) {
            return null;
        }

        foreach (['REDIS_HOST', 'REDIS_DATABASE', 'REDIS_PREFIX'] as $required) {
            if ($settings[$required] === '') {
                throw new \InvalidArgumentException("{$required} is required with USE_REDIS=yes");
            }
        }
        if (self::yesNo($settings, 'REDIS_SSL')) {
            throw new \InvalidArgumentException('REDIS_SSL=yes is not supported');
        }

        $port = $settings['REDIS_PORT'];
        if (!ctype_digit($port) || (int) $port < 1 || (int) $port > 65535) {
            throw new \InvalidArgumentException("Invalid REDIS_PORT: {$port}");
        }
        $database = $settings['REDIS_DATABASE'];
        if (!ctype_digit($database) || \strlen($database) > 9) {
            throw new \InvalidArgumentException("Invalid REDIS_DATABASE: {$database}");
        }
        $timeout = Duration::parse($settings['REDIS_TIMEOUT'], 'ms');
        if ($timeout === null || $timeout === 0) {
            throw new \InvalidArgumentException("Invalid REDIS_TIMEOUT: {$settings['REDIS_TIMEOUT']}");
        }

        return [
            'host' => $settings['REDIS_HOST'],
            'port' => (int) $port,
            'timeout_ms' => $timeout,
            'database' => (int) $database,
            'prefix' => $settings['REDIS_PREFIX'],
            'username' => $settings['REDIS_USERNAME'] === '' ? null : $settings['REDIS_USERNAME'],
            'password' => $settings['REDIS_PASSWORD'] === '' ? null : $settings['REDIS_PASSWORD'],
        ];
    }

    /**
     * @param array<string, string> $settings
     * @return array{list<string>, string|null}
     */
    private static function selfCheck(array $settings): array
    {
        $urls = array_values(array_unique(EnvFile::split($settings['SELF_CHECK_URLS'])));
        if (\count($urls) > self::MAX_SELF_CHECK_URLS) {
            throw new \InvalidArgumentException('SELF_CHECK_URLS must name 1 to ' . self::MAX_SELF_CHECK_URLS . ' URLs, separated by spaces');
        }
        foreach ($urls as $i => $url) {
            if (preg_match(self::SELF_CHECK_URL, $url) !== 1) {
                throw new \InvalidArgumentException('URL ' . ($i + 1) . ' in SELF_CHECK_URLS is not an http or https URL with no user, password or fragment');
            }
        }

        $connectTo = $settings['SELF_CHECK_CONNECT_TO'];
        if ($connectTo !== '' && (preg_match(self::HOST_PORT, $connectTo, $match) !== 1 || (int) $match[2] > 65535)) {
            throw new \InvalidArgumentException('SELF_CHECK_CONNECT_TO must be host:port');
        }

        return [$urls, $connectTo === '' ? null : $connectTo];
    }

    /** @param array<string, string> $settings */
    private static function yesNo(array $settings, string $key): bool
    {
        return match ($settings[$key]) {
            'yes' => true,
            'no' => false,
            default => throw new \InvalidArgumentException("{$key} must be yes or no"),
        };
    }
}
