<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Controllers;

use App\Models\User;
use Illuminate\Auth\SessionGuard;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use League\OAuth2\Server\Exception\OAuthServerException;
use LogicException;
use PanelAuth\OAuthProvider\Entities\UserEntity;
use PanelAuth\OAuthProvider\Http\OAuthErrorResponder;
use PanelAuth\OAuthProvider\Services\AuthorizationRequestResumeStore;
use Symfony\Component\HttpFoundation\Response;

final class ReauthenticationController
{
    public function __invoke(
        Request $request,
        AuthorizationRequestResumeStore $resumeRequests,
        OAuthErrorResponder $errorResponder,
    ): Response {
        try {
            $resumeId = $request->isMethod('POST')
                ? $request->request->get('resume')
                : $request->query->get('resume');
            $user = $request->user();

            if (! is_string($resumeId)
                || preg_match('/\A[0-9a-f]{64}\z/D', $resumeId) !== 1
                || ! $user instanceof User) {
                throw OAuthServerException::invalidRequest('oauth_provider_resume');
            }

            $userIdentifier = (new UserEntity($user))->getIdentifier();

            if ($resumeRequests->find($request, $resumeId, $userIdentifier) === null) {
                throw OAuthServerException::invalidRequest('oauth_provider_resume');
            }

            if ($request->isMethod('POST')) {
                $this->logoutCurrentDevice();
                $intendedUrl = route('oauth-provider.authorize', [
                    'oauth_provider_resume' => $resumeId,
                ], false);

                return redirect()->setIntendedUrl($intendedUrl)->route('filament.app.auth.login');
            }

            return response()->view('oauth-provider::reauthenticate', [
                'resumeId' => $resumeId,
            ]);
        } catch (OAuthServerException $exception) {
            return $errorResponder->toLaravel($exception);
        }
    }

    private function logoutCurrentDevice(): void
    {
        $guard = Auth::guard('web');

        if (! $guard instanceof SessionGuard) {
            throw new LogicException('The OAuth provider requires Pelican web session authentication.');
        }

        $guard->logoutCurrentDevice();
    }
}
