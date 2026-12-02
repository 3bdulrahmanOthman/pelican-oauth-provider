<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

final class ValidatedAccessToken
{
    /** @param list<string> $scopes */
    public function __construct(
        public readonly string $jti,
        public readonly string $clientId,
        public readonly string $userUuid,
        public readonly array $scopes,
    ) {}
}
