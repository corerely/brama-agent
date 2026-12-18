<?php

declare(strict_types=1);

namespace Brama;

interface ErrorCounter
{
    public function increment(string $name): void;
}
