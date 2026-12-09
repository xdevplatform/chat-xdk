<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

enum SendProblem: string
{
    case ConversationKeyOutOfDate = 'conversation_key_out_of_date';
    case RecipientKeyChanged = 'recipient_key_changed';
    case ConnectedAppKeysChanged = 'connected_app_keys_changed';
}
