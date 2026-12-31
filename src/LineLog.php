<?php

declare(strict_types=1);

namespace Brama;

/**
 * A file that requests append short lines to, without a lock, for a job to read (see Stats and Crawlers).
 * At the cap it takes no more.
 */
final class LineLog
{
    public const CAP = 16 * 1024 * 1024;

    public const FAILED = 'failed';

    public const FILLED = 'filled';

    public const FULL = 'full';

    public function __construct(private readonly string $file, private readonly int $cap)
    {
    }

    /** @return self::FAILED|self::FILLED|self::FULL|null FILLED for the one line that reaches the cap, FULL for a line not taken */
    public function append(string $line): ?string
    {
        $file = @fopen($this->file, 'a');
        if ($file === false) {
            return self::FAILED;
        }

        try {
            $size = fstat($file)['size'] ?? 0;
            if ($size >= $this->cap) {
                return self::FULL;
            }
            if (@fwrite($file, $line) !== \strlen($line)) {
                return self::FAILED;
            }

            return $size + \strlen($line) >= $this->cap ? self::FILLED : null;
        } finally {
            fclose($file);
        }
    }
}
