<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use PanelAuth\OAuthProvider\Exceptions\InvalidJwtException;
use PanelAuth\OAuthProvider\Services\JwtTokenService;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final class UserInfoController
{
    private const REALM = 'oauth-provider';

    public function __invoke(Request $request, JwtTokenService $jwtTokens): Response
    {
        try {
            $authorization = $request->header('Authorization');
            $accessToken = $this->accessToken(is_string($authorization) ? $authorization : null);

            if ($accessToken === null || strlen($accessToken) > 16_384) {
                return $this->invalidToken($authorization === null || $authorization === '');
            }

            $validated = $jwtTokens->validateAccessToken($accessToken);

            if (! in_array('openid', $validated->scopes, true)) {
                return $this->insufficientScope();
            }

            $user = DB::table('users')->where('uuid', $validated->userUuid)->first();

            if ($user === null) {
                return $this->invalidToken(false);
            }

            $claims = ['sub' => $validated->userUuid];

            if (in_array('profile', $validated->scopes, true)) {
                foreach (['username' => 'preferred_username', 'language' => 'locale', 'timezone' => 'zoneinfo'] as $attribute => $claim) {
                    $value = $user->{$attribute} ?? null;

                    if (is_string($value) && $value !== '') {
                        $claims[$claim] = $value;
                    }
                }
            }

            if (in_array('email', $validated->scopes, true)) {
                $email = $user->email ?? null;

                if (is_string($email) && $email !== '') {
                    $claims['email'] = $email;
                }
            }

            return response()->json($claims, 200, ['Content-Type' => 'application/json']);
        } catch (InvalidJwtException) {
            return $this->invalidToken(false);
        } catch (Throwable $exception) {
            Log::error('OAuth UserInfo request failed.', ['exception' => $exception::class]);

            return $this->invalidToken(false);
        }
    }

    private function accessToken(?string $authorization): ?string
    {
        if ($authorization === null || $authorization === '') {
            return null;
        }

        if (preg_match('/\ABearer +(\S+)\z/i', $authorization, $matches) !== 1) {
            return null;
        }

        return $matches[1];
    }

    private function insufficientScope(): Response
    {
        return response()->json(['error' => 'insufficient_scope'], 403, [
            'WWW-Authenticate' => 'Bearer realm="'.self::REALM.'", error="insufficient_scope"',
            'Cache-Control' => 'no-store, private',
        ]);
    }

    private function invalidToken(bool $missingCredentials): Response
    {
        $challenge = 'Bearer realm="'.self::REALM.'"';

        if (! $missingCredentials) {
            $challenge .= ', error="invalid_token"';
        }

        return response()->json(['error' => 'invalid_token'], 401, [
            'WWW-Authenticate' => $challenge,
            'Cache-Control' => 'no-store, private',
        ]);
    }
}
