<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Controllers;

use Illuminate\Http\JsonResponse;
use PanelAuth\OAuthProvider\Services\Issuer;

final readonly class DiscoveryController
{
    public function __construct(private Issuer $issuer) {}

    public function __invoke(): JsonResponse
    {
        return response()->json([
            'issuer' => $this->issuer->uri,
            'authorization_endpoint' => $this->issuer->endpoint('/oauth/authorize'),
            'token_endpoint' => $this->issuer->endpoint('/oauth/token'),
            'jwks_uri' => $this->issuer->endpoint('/oauth/jwks'),
            'revocation_endpoint' => $this->issuer->endpoint('/oauth/revoke'),
            'userinfo_endpoint' => $this->issuer->endpoint('/oauth/userinfo'),
            'response_types_supported' => ['code'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'scopes_supported' => ['openid', 'profile', 'email'],
            'response_modes_supported' => ['query'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'token_endpoint_auth_methods_supported' => ['none', 'client_secret_basic', 'client_secret_post'],
            'revocation_endpoint_auth_methods_supported' => ['none', 'client_secret_basic', 'client_secret_post'],
            'claims_supported' => ['sub', 'preferred_username', 'locale', 'zoneinfo', 'email'],
            'claims_parameter_supported' => false,
            'request_parameter_supported' => false,
            'request_uri_parameter_supported' => false,
        ]);
    }
}
