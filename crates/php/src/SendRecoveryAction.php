<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

enum SendRecoveryAction: string
{
    case Reencrypt = 'reencrypt';
    case RotateKey = 'rotate_key';
}
