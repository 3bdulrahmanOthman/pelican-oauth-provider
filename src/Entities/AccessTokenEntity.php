<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Entities;

use DateTimeImmutable;
use InvalidArgumentException;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Builder;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use LogicException;

final class AccessTokenEntity implements AccessTokenEntityInterface
{
    /** @var non-empty-string|null */
    private ?string $identifier = null;

    private ?ClientEntityInterface $client = null;

    /** @var non-empty-string|null */
    private ?string $userIdentifier = null;

    private ?DateTimeImmutable $expiryDateTime = null;

    private ?CryptKeyInterface $privateKey = null;

    /** @var list<ScopeEntityInterface> */
    private array $scopes = [];

    /** @var non-empty-string */
    private readonly string $issuer;

    public function __construct(
        string $issuer,
        private readonly ?string $keyId = null,
    ) {
        if ($issuer === '') {
            throw new InvalidArgumentException('The access token issuer cannot be empty.');
        }

        $this->issuer = $issuer;
    }

    public function getIdentifier(): string
    {
        return $this->identifier ?? throw new LogicException('The access token identifier has not been set.');
    }

    public function setIdentifier(string $identifier): void
    {
        $this->identifier = $this->validateNonEmptyString($identifier, 'Access token identifiers cannot be empty.');
    }

    public function getExpiryDateTime(): DateTimeImmutable
    {
        return $this->expiryDateTime ?? throw new LogicException('The access token expiry has not been set.');
    }

    public function setExpiryDateTime(DateTimeImmutable $dateTime): void
    {
        $this->expiryDateTime = $dateTime;
    }

    public function setPrivateKey(CryptKeyInterface $privateKey): void
    {
        // League reapplies its startup key after repository creation; the per-token snapshot must win.
        if ($this->privateKey !== null) {
            return;
        }

        $this->privateKey = $privateKey;
    }

    public function setUserIdentifier(string $identifier): void
    {
        $this->userIdentifier = $this->validateNonEmptyString($identifier, 'User identifiers cannot be empty.');
    }

    public function getUserIdentifier(): ?string
    {
        return $this->userIdentifier;
    }

    public function getClient(): ClientEntityInterface
    {
        return $this->client ?? throw new LogicException('The access token client has not been set.');
    }

    public function setClient(ClientEntityInterface $client): void
    {
        $this->client = $client;
    }

    public function addScope(ScopeEntityInterface $scope): void
    {
        $this->scopes[] = $scope;
    }

    /** @return list<ScopeEntityInterface> */
    public function getScopes(): array
    {
        return $this->scopes;
    }

    public function toString(): string
    {
        $privateKey = $this->privateKey ?? throw new LogicException('The access token signing key has not been set.');
        $now = new DateTimeImmutable;
        $builder = Builder::new(new JoseEncoder, ChainedFormatter::default())
            ->issuedBy($this->issuer)
            ->permittedFor($this->getClient()->getIdentifier())
            ->identifiedBy($this->getIdentifier())
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($this->getExpiryDateTime())
            ->withClaim('scope', implode(' ', array_map(
                static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
                $this->scopes,
            )));

        if ($this->userIdentifier !== null) {
            $builder = $builder->relatedTo($this->userIdentifier);
        }

        if ($this->keyId !== null) {
            $builder = $builder->withHeader('kid', $this->keyId);
        }

        $keyContents = $privateKey->getKeyContents();

        if ($keyContents === '') {
            throw new InvalidArgumentException('The access token signing key cannot be empty.');
        }

        return $builder->getToken(new Sha256, InMemory::plainText($keyContents))->toString();
    }

    /** @return non-empty-string */
    private function validateNonEmptyString(string $value, string $message): string
    {
        if ($value === '') {
            throw new InvalidArgumentException($message);
        }

        return $value;
    }
}
