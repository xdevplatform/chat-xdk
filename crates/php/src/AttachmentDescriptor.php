<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class AttachmentDescriptor implements \JsonSerializable
{
    public function __construct(
        public readonly string $attachmentType,
        public readonly ?string $mediaHashKey = null,
        public readonly ?int $width = null,
        public readonly ?int $height = null,
        public readonly ?int $filesizeBytes = null,
        public readonly ?string $filename = null,
        public readonly ?int $mediaType = null,
        public readonly ?int $durationMillis = null,
        public readonly ?string $plaintextSha256 = null,
        public readonly ?string $url = null,
        public readonly ?string $displayTitle = null,
        public readonly ?UrlAttachmentImageDescriptor $bannerImage = null,
        public readonly ?UrlAttachmentImageDescriptor $faviconImage = null,
        public readonly ?string $restId = null,
        public readonly ?string $postUrl = null,
    ) {}

    public static function media(
        string $mediaHashKey,
        int $width,
        int $height,
        int $filesizeBytes,
        string $filename,
        ?int $mediaType = null,
        ?int $durationMillis = null,
        ?string $plaintextSha256 = null,
    ): self {
        return new self(
            attachmentType: 'media',
            mediaHashKey: $mediaHashKey,
            width: $width,
            height: $height,
            filesizeBytes: $filesizeBytes,
            filename: $filename,
            mediaType: $mediaType,
            durationMillis: $durationMillis,
            plaintextSha256: $plaintextSha256,
        );
    }

    public static function urlCard(
        string $url,
        ?string $displayTitle = null,
        ?UrlAttachmentImageDescriptor $bannerImage = null,
        ?UrlAttachmentImageDescriptor $faviconImage = null,
    ): self {
        return new self(
            attachmentType: 'url',
            url: $url,
            displayTitle: $displayTitle,
            bannerImage: $bannerImage,
            faviconImage: $faviconImage,
        );
    }

    public static function post(
        ?string $restId = null,
        ?string $postUrl = null,
    ): self {
        return new self(
            attachmentType: 'post',
            restId: $restId,
            postUrl: $postUrl,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = ['attachment_type' => $this->attachmentType];
        if ($this->mediaHashKey !== null) {
            $out['media_hash_key'] = $this->mediaHashKey;
        }
        if ($this->width !== null) {
            $out['width'] = $this->width;
        }
        if ($this->height !== null) {
            $out['height'] = $this->height;
        }
        if ($this->filesizeBytes !== null) {
            $out['filesize_bytes'] = $this->filesizeBytes;
        }
        if ($this->filename !== null) {
            $out['filename'] = $this->filename;
        }
        if ($this->mediaType !== null) {
            $out['media_type'] = $this->mediaType;
        }
        if ($this->durationMillis !== null) {
            $out['duration_millis'] = $this->durationMillis;
        }
        if ($this->plaintextSha256 !== null) {
            $out['plaintext_sha256'] = $this->plaintextSha256;
        }
        if ($this->url !== null) {
            $out['url'] = $this->url;
        }
        if ($this->displayTitle !== null) {
            $out['display_title'] = $this->displayTitle;
        }
        if ($this->bannerImage !== null) {
            $out['banner_image'] = $this->bannerImage->toArray();
        }
        if ($this->faviconImage !== null) {
            $out['favicon_image'] = $this->faviconImage->toArray();
        }
        if ($this->restId !== null) {
            $out['rest_id'] = $this->restId;
        }
        if ($this->postUrl !== null) {
            $out['post_url'] = $this->postUrl;
        }
        return $out;
    }

    /**
     * @return array<string, mixed>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
