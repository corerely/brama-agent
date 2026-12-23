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
     * An invalid entry is left out on its own, as in the whitelist and the blacklist.
     *
     * @param array<string, string> $settings the KEYS
     * @return array{section: array<string, mixed>, invalid: array<string, array<string, list<string>>>} the rules file's override section
     */
    public static function compile(array $settings): array
    {
        $entries = static fn (string $key): array => EnvFile::split($settings[$key] ?? '');
        $allow = Whitelist::compile($entries('OVERRIDE_ALLOW_IP'), $entries('OVERRIDE_ALLOW_USER_AGENT'), $entries('OVERRIDE_ALLOW_URI'));
        $block = Blacklist::compile([
            'ip' => $entries('OVERRIDE_BLOCK_IP'),
            'user_agent' => $entries('OVERRIDE_BLOCK_USER_AGENT'),
            'uri' => $entries('OVERRIDE_BLOCK_URI'),
        ]);

        return [
            'section' => ['allow' => $allow['section'], 'block' => $block['section']],
            'invalid' => ['override_allow' => array_filter($allow['invalid']), 'override_block' => array_filter($block['invalid'])],
        ];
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
}
