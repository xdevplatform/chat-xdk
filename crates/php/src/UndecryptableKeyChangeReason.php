<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

enum UndecryptableKeyChangeReason: string
{
    case Locked = 'Locked';
    case NotARecipient = 'NotARecipient';
    case OtherKeyVersion = 'OtherKeyVersion';
    case DecryptionFailed = 'DecryptionFailed';
}
