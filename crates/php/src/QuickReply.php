<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class QuickReply implements \JsonSerializable
{
    public function __construct(
        public ?QuickReplyRequest $request = null,
        public ?QuickReplyResponse $response = null,
    ) {}

    public static function request(QuickReplyOptionsRequest $options): self
    {
        return new self(request: new QuickReplyRequest(options: $options));
    }

    public static function response(QuickReplyOptionsResponse $options): self
    {
        return new self(response: new QuickReplyResponse(options: $options));
    }

    /**
     * @param self|array<string, mixed>|null $data
     */
    public static function fromArray(self|array|null $data): ?self
    {
        if ($data === null) {
            return null;
        }
        if ($data instanceof self) {
            return $data;
        }
        $req = isset($data['request']) && (is_array($data['request']) || $data['request'] instanceof QuickReplyRequest)
            ? QuickReplyRequest::fromArray($data['request'])
            : null;
        $res = isset($data['response']) && (is_array($data['response']) || $data['response'] instanceof QuickReplyResponse)
            ? QuickReplyResponse::fromArray($data['response'])
            : null;
        return new self(request: $req, response: $res);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [];
        if ($this->request !== null) {
            $out['request'] = (object) $this->request->toArray();
        }
        if ($this->response !== null) {
            $out['response'] = (object) $this->response->toArray();
        }
        return $out;
    }

    public function jsonSerialize(): object
    {
        return (object) $this->toArray();
    }
}
