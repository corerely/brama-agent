<?php

declare(strict_types=1);

namespace Brama;

enum RulesError: string
{
    case Missing = 'rules_missing';
    case Unreadable = 'rules_unreadable';
    case Invalid = 'rules_invalid';
    case WrongSchema = 'rules_wrong_schema';
}
