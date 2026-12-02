<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Entities;

use InvalidArgumentException;
use League\OAuth2\Server\Entities\ClientEntityInterface;

final class ClientEntity implements ClientEntityInterface
{
    private const SUPPORTED_GRANT_TYPES = ['authorization_code', 'refresh_token'];

    /** @var non-empty-string */
    private readonly string $identifier;

    /**
     * @param  list<string>|string  $redirectUri
     */
    public function __construct(
        string $identifier,
        private readonly string $name,
        private readonly string|array $redirectUri,
        private readonly bool $confidential,
    ) {
        if ($identifier === '') {
            throw new InvalidArgumentException('Client identifiers cannot be empty.');
        }

        $this->identifier = $identifier;
    }

    public function getIdentifier(): string
    {
        return $this->identifier;
    }

    public function getName(): string
    {
        return $this->name;
    }

    /** @return  list<string>|string  */
    public function getRedirectUri(): string|array
    {
        return $this->redirectUri;
    }

    public function isConfidential(): bool
    {
        return $this->confidential;
    }

    public function supportsGrantType(string $grantType): bool
    {
        return in_array($grantType, self::SUPPORTED_GRANT_TYPES, true);
    }
}
