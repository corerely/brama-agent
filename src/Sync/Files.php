<?php

declare(strict_types=1);

namespace Brama\Sync;

final class Files
{
    /** @throws SyncFailed */
    public static function replace(string $path, string $content, int $mode = 0o644): void
    {
        $dir = \dirname($path);
        if (!is_dir($dir) && !@mkdir($dir, 0o775, true) && !is_dir($dir)) {
            throw new SyncFailed("Cannot create {$dir}");
        }
        $temporary = $dir . '/.' . basename($path) . '.tmp-' . bin2hex(random_bytes(6));
        $file = @fopen($temporary, 'x');
        if ($file === false) {
            throw new SyncFailed("Cannot create {$temporary}");
        }
        $written = @chmod($temporary, $mode) && @fwrite($file, $content) === \strlen($content) && @fflush($file);
        fclose($file);
        if (!$written || !@rename($temporary, $path)) {
            @unlink($temporary);
            throw new SyncFailed("Cannot write {$path}");
        }
    }
}
