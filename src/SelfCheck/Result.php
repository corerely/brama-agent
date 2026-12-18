<?php

declare(strict_types=1);

namespace Brama\SelfCheck;

enum Result: string
{
    case Passed = 'passed';
    case AgentDisabled = 'agent_disabled';
    case ShopFailing = 'shop_failing';
    case AgentNotRunning = 'agent_not_running';
    case NotChecked = 'not_checked';

    public function exitCode(): int
    {
        return match ($this) {
            self::Passed => 0,
            self::AgentDisabled => 1,
            self::ShopFailing => 2,
            self::AgentNotRunning => 4,
            self::NotChecked => 5,
        };
    }
}
