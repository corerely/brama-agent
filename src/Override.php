<?php

declare(strict_types=1);

namespace Brama;

/**
 * The policy's OVERRIDE_ALLOW_* and OVERRIDE_BLOCK_* rules, checked before every other check,
 * allow before block. Sync compiles them from the bundle into the rules file's override section.
 */
final class Override
{
    public const REASON = 'override';

    public const KEYS = [
        'OVERRIDE_ALLOW_IP',
        'OVERRIDE_ALLOW_USER_AGENT',
        'OVERRIDE_ALLOW_URI',
        'OVERRIDE_BLOCK_IP',
        'OVERRIDE_BLOCK_USER_AGENT',
        'OVERRIDE_BLOCK_URI',
    ];

    private function __construct(
        private readonly Whitelist $allow,
        private readonly Blacklist $block,
    ) {
    }

    /**
     * Unlike the whitelist and the blacklist, one invalid entry refuses the whole set, as it
     * made override.env invalid before G6.2.
     *
     * @param array<string, string> $settings the KEYS
     * @return array<string, mixed> the rules file's override section
     * @throws \InvalidArgumentException
     */
    public static function compile(array $settings): array
    {
        $allow = Whitelist::compile(
            EnvFile::split($settings['OVERRIDE_ALLOW_IP']),
            EnvFile::split($settings['OVERRIDE_ALLOW_USER_AGENT']),
            EnvFile::split($settings['OVERRIDE_ALLOW_URI']),
        );
        self::rejectInvalid('OVERRIDE_ALLOW', $allow['invalid']);
        $block = Blacklist::compile([
            'ip' => EnvFile::split($settings['OVERRIDE_BLOCK_IP']),
            'user_agent' => EnvFile::split($settings['OVERRIDE_BLOCK_USER_AGENT']),
            'uri' => EnvFile::split($settings['OVERRIDE_BLOCK_URI']),
        ]);
        self::rejectInvalid('OVERRIDE_BLOCK', $block['invalid']);

        return ['allow' => $allow['section'], 'block' => $block['section']];
    }

    /** @param array<string, mixed> $section */
    public static function fromSection(array $section): self
    {
        return new self(Whitelist::fromSection($section['allow']), Blacklist::fromSection($section['block']));
    }

    public function check(Request $request, ErrorCounter $errors): ?Decision
    {
        $allowed = $this->allow->check($request, $errors);
        if ($allowed !== null) {
            return Decision::allow(self::REASON, 'override_allow', $allowed->data);
        }

        $blocked = $this->block->check($request, $errors);

        return $blocked === null ? null : Decision::block(self::REASON, 'override_block', $blocked->data);
    }

    /** @param array<string, list<string>> $invalid */
    private static function rejectInvalid(string $prefix, array $invalid): void
    {
        foreach ($invalid as $kind => $entries) {
            if ($entries !== []) {
                throw new \InvalidArgumentException("Invalid {$prefix}_" . strtoupper($kind) . ': ' . implode(' ', $entries));
            }
        }
    }
}
