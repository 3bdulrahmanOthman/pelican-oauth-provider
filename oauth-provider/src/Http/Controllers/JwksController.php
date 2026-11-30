<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Controllers;

use Illuminate\Http\JsonResponse;
use PanelAuth\OAuthProvider\Services\JwtKeyService;

final readonly class JwksController
{
    public function __construct(private JwtKeyService $keyService) {}

    public function __invoke(): JsonResponse
    {
        return response()->json($this->keyService->jwks());
    }
}
