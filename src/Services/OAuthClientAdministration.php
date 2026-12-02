<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use LogicException;
use PanelAuth\OAuthProvider\Exceptions\InvalidClientSecretException;
use PanelAuth\OAuthProvider\Exceptions\InvalidRedirectUriException;
use PanelAuth\OAuthProvider\Exceptions\InvalidScopeException;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Models\TokenFamily;

final class OAuthClientAdministration
{
    private const MAX_NAME_LENGTH = 255;

    private const MAX_DESCRIPTION_LENGTH = 2000;

    private const MAX_REDIRECT_URIS = 20;

    private const SUPPORTED_SCOPES = ['openid', 'profile', 'email'];

    public function __construct(
        private readonly OAuthClientSecret $clientSecret,
        private readonly RedirectUriValidator $redirectUriValidator,
        private readonly ScopeRegistry $scopeRegistry,
        private readonly OAuthReplayRevocationService $revocations,
        private readonly bool $allowLoopbackHttp = false,
    ) {}

    /**
     * @param  array<mixed>  $redirectUris
     * @param  array<mixed>  $scopes
     * @return array{client: OAuthClient, secret: string|null}
     */
    public function create(string $name, ?string $description, bool $confidential, array $redirectUris, array $scopes): array
    {
        $name = $this->validateName($name);
        $description = $this->validateDescription($description);
        $redirectUris = $this->validateRedirectUris($redirectUris);
        $scopes = $this->validateScopes($scopes);
        $secret = $confidential ? $this->clientSecret->generateSecret() : null;

        $client = OAuthClient::query()->create([
            'client_id' => $this->clientSecret->generateClientId(),
            'name' => $name,
            'description' => $description,
            'confidential' => $confidential,
            'secret' => $secret,
            'redirect_uris' => $redirectUris,
            'scopes' => $scopes,
        ]);

        return ['client' => $client, 'secret' => $secret];
    }

    /**
     * @param  array<mixed>  $redirectUris
     * @param  array<mixed>  $scopes
     */
    public function update(OAuthClient $client, string $name, ?string $description, array $redirectUris, array $scopes): void
    {
        if ($client->isRevoked()) {
            throw new LogicException('A revoked OAuth client cannot be updated.');
        }

        $name = $this->validateName($name);
        $description = $this->validateDescription($description);
        $redirectUris = $this->validateRedirectUris($redirectUris);
        $scopes = $this->validateScopes($scopes);

        $client->update([
            'name' => $name,
            'description' => $description,
            'redirect_uris' => $redirectUris,
            'scopes' => $scopes,
        ]);
    }

    public function rotateSecret(OAuthClient $client): string
    {
        if ($client->isPublic()) {
            throw new InvalidClientSecretException;
        }

        $secret = DB::transaction(function () use ($client): string {
            $query = OAuthClient::query()->whereKey($client->getKey());
            $query->getQuery()->lockForUpdate();
            $locked = $query->firstOrFail();

            if ($locked->isRevoked()) {
                throw new LogicException('A revoked OAuth client cannot rotate its secret.');
            }

            if ($locked->isPublic()) {
                throw new InvalidClientSecretException;
            }

            $secret = $this->clientSecret->generateSecret();
            $locked->update(['secret' => $secret]);

            $this->revocations->revokePending(
                $this->clientRefreshFamilies($locked),
                $this->clientPendingAuthorizationCodes($locked),
            );

            $client->refresh();

            return $secret;
        });

        if (! is_string($secret)) {
            throw new LogicException('The client secret rotation returned an invalid result.');
        }

        return $secret;
    }

    private function validateName(string $name): string
    {
        $name = trim($name);

        if ($name === '' || mb_strlen($name) > self::MAX_NAME_LENGTH || preg_match('/[\x00-\x1F\x7F]/', $name) === 1) {
            throw new InvalidArgumentException('The OAuth client name is invalid.');
        }

        return $name;
    }

    private function validateDescription(?string $description): ?string
    {
        if ($description === null) {
            return null;
        }

        if (mb_strlen($description) > self::MAX_DESCRIPTION_LENGTH
            || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $description) === 1) {
            throw new InvalidArgumentException('The OAuth client description is invalid.');
        }

        return $description;
    }

    /**
     * @param  array<mixed>  $redirectUris
     * @return list<string>
     */
    private function validateRedirectUris(array $redirectUris): array
    {
        if (! array_is_list($redirectUris) || $redirectUris === [] || count($redirectUris) > self::MAX_REDIRECT_URIS) {
            throw new InvalidRedirectUriException;
        }

        $validated = [];

        foreach ($redirectUris as $redirectUri) {
            if (! is_string($redirectUri) || in_array($redirectUri, $validated, true)) {
                throw new InvalidRedirectUriException;
            }

            $this->redirectUriValidator->validateRegistration($redirectUri, $this->allowLoopbackHttp);
            $validated[] = $redirectUri;
        }

        return $validated;
    }

    /**
     * @param  array<mixed>  $scopes
     * @return list<string>
     */
    private function validateScopes(array $scopes): array
    {
        if (! array_is_list($scopes) || $scopes === []) {
            throw new InvalidScopeException;
        }

        $this->scopeRegistry->assertRequestedScopesAllowed($scopes, self::SUPPORTED_SCOPES);

        $validated = [];

        foreach ($scopes as $scope) {
            if (! is_string($scope)) {
                throw new InvalidScopeException;
            }

            $validated[] = $scope;
        }

        return array_values(array_unique($validated));
    }

    /** @return list<string> */
    private function clientRefreshFamilies(OAuthClient $client): array
    {
        $families = [];

        foreach (TokenFamily::query()->where('client_id', $client->id)->pluck('refresh_family_id') as $familyId) {
            if (! is_string($familyId) || $familyId === '') {
                throw new LogicException('A token family has an invalid refresh family identifier.');
            }

            $families[] = $familyId;
        }

        return $families;
    }

    /** @return list<int> */
    private function clientPendingAuthorizationCodes(OAuthClient $client): array
    {
        $codes = [];

        foreach (AuthorizationCode::query()->where('client_id', $client->id)->whereNull('revoked_at')->pluck('id') as $codeId) {
            if (! is_int($codeId)) {
                throw new LogicException('An authorization code has an invalid identifier.');
            }

            $codes[] = $codeId;
        }

        return $codes;
    }
}
