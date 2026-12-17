<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

enum ScreenCaptureChange: string
{
    case BlockingEnabled = 'BlockingEnabled';
    case BlockingDisabled = 'BlockingDisabled';
    case DetectionEnabled = 'DetectionEnabled';
    case DetectionDisabled = 'DetectionDisabled';
}
