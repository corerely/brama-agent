<?php

declare(strict_types=1);

namespace Brama\Status;

use Brama\Paths;
use Brama\Sync\Files;
use Brama\Sync\SyncFailed;

final class AgentId
{
    private const ID = '/^[0-9a-f]{32}$/D';

    public static function read(Paths $paths): ?string
    {
        $id = trim((string) @file_get_contents($paths->agentId(), false, null, 0, 64));

        return preg_match(self::ID, $id) === 1 ? $id : null;
    }

    public static function ensure(Paths $paths): ?string
    {
        $id = self::read($paths);
        if ($id !== null) {
            return $id;
        }
        try {
            Files::replace($paths->agentId(), bin2hex(random_bytes(16)) . "\n");
        } catch (SyncFailed) {
            return null;
        }

        return self::read($paths);
    }
}
