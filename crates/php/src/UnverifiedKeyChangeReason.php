<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

enum UnverifiedKeyChangeReason: string
{
    case MissingSigningKey = 'MissingSigningKey';
    case RejectedSigningKey = 'RejectedSigningKey';
    case InvalidSignature = 'InvalidSignature';
    case Unverifiable = 'Unverifiable';
}
