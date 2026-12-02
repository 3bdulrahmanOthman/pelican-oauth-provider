<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use App\Models\User;
use Closure;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Date;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use PanelAuth\OAuthProvider\Entities\UserEntity;
use PanelAuth\OAuthProvider\Exceptions\InvalidJwtException;
use PanelAuth\OAuthProvider\Http\OAuthErrorResponder;
use PanelAuth\OAuthProvider\Http\Psr7HttpAdapter;
use PanelAuth\OAuthProvider\Services\AuthorizationRequestResumeStore;
use PanelAuth\OAuthProvider\Services\JwtTokenService;
use PanelAuth\OAuthProvider\Services\OAuthAuthenticationTime;
use Symfony\Component\HttpFoundation\Response;

final class PrepareOAuthAuthorization
{
    public const AUTHORIZATION_ATTRIBUTE = 'oauth_provider.authorization';

    public const AUTHENTICATION_TIME_ATTRIBUTE = 'oauth_provider.authenticated_at';

    public const PROMPT_NONE_ATTRIBUTE = 'oauth_provider.prompt_none';

    public const RESUME_ID_ATTRIBUTE = 'oauth_provider.resume_id';

    private const PARAMETER_LIMITS = [
        'response_type' => 16,
        'client_id' => 255,
        'redirect_uri' => 2048,
        'scope' => 1024,
        'state' => 2048,
        'code_challenge' => 128,
        'code_challenge_method' => 16,
        'nonce' => 2048,
        'response_mode' => 16,
        'prompt' => 64,
        'max_age' => 19,
        'id_token_hint' => 16_384,
        'claims' => 4096,
        'request' => 16_384,
        'request_uri' => 2048,
    ];

    public function __construct(
        private readonly AuthorizationServer $server,
        private readonly Psr7HttpAdapter $adapter,
        private readonly OAuthErrorResponder $errorResponder,
        private readonly AuthorizationRequestResumeStore $resumeRequests,
        private readonly OAuthAuthenticationTime $authenticationTime,
        private readonly JwtTokenService $jwtService,
    ) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        try {
            $resumeId = $this->resumeIdentifier($request);
            $parameters = $resumeId === null
                ? $this->requestParameters($request)
                : $this->resumedParameters($request, $resumeId);

            if ($resumeId !== null) {
                $request->attributes->set(self::RESUME_ID_ATTRIBUTE, $resumeId);
            }

            $parameters = $this->validateParameters($request, $parameters);
            $prompt = $this->promptValues($parameters);
            $maxAge = $this->maximumAge($parameters);
            $authorization = $this->server->validateAuthorizationRequest(
                $this->adapter->fromLaravel($request)->withQueryParams($parameters),
            );

            if ($request->isMethod('POST')) {
                $this->validateOrigin($request, $authorization);
            }

            $this->validateIdTokenHint($request, $authorization, $parameters);
            $user = $this->currentUser($request);
            $authTime = $user === null ? null : $this->authenticationTime->forUser($user);
            $promptNone = in_array('none', $prompt, true);
            $requiresLogin = $this->requiresLogin($prompt, $maxAge, $authTime);

            if ($promptNone && ($user === null || $requiresLogin)) {
                return $this->errorResponder->toAuthorizationRedirect('login_required', $authorization);
            }

            if ($user === null || $requiresLogin) {
                return $this->redirectToLogin($request, $parameters, $this->userUuid($user));
            }

            $request->attributes->set(self::AUTHORIZATION_ATTRIBUTE, $authorization);
            $request->attributes->set(self::AUTHENTICATION_TIME_ATTRIBUTE, $authTime);
            $request->attributes->set(self::PROMPT_NONE_ATTRIBUTE, $promptNone);

            return $next($request);
        } catch (OAuthServerException $exception) {
            return $this->errorResponder->toLaravel($exception);
        } catch (InvalidJwtException) {
            return $this->errorResponder->toLaravel(OAuthServerException::invalidRequest('id_token_hint'));
        }
    }

    private function resumeIdentifier(Request $request): ?string
    {
        if (! $request->isMethod('GET') && ! $request->isMethod('HEAD')) {
            return null;
        }

        if (! $request->query->has('oauth_provider_resume')) {
            return null;
        }

        if ($request->query->count() !== 1) {
            throw OAuthServerException::invalidRequest('oauth_provider_resume');
        }

        $requestId = $request->query->get('oauth_provider_resume');

        if (! is_string($requestId) || preg_match('/\A[0-9a-f]{64}\z/D', $requestId) !== 1) {
            throw OAuthServerException::invalidRequest('oauth_provider_resume');
        }

        return $requestId;
    }

    /** @return array<string, mixed> */
    private function resumedParameters(Request $request, string $requestId): array
    {
        $record = $this->resumeRequests->find($request, $requestId, $this->userUuid($this->currentUser($request)));

        if ($record === null) {
            throw OAuthServerException::invalidRequest('oauth_provider_resume');
        }

        $parameters = $record['parameters'];

        if (array_key_exists('prompt', $parameters)) {
            $prompt = array_values(array_filter(
                explode(' ', $parameters['prompt']),
                static fn (string $value): bool => $value !== 'login',
            ));

            if ($prompt === []) {
                unset($parameters['prompt']);
            } else {
                $parameters['prompt'] = implode(' ', $prompt);
            }
        }

        if ($this->maximumAge($parameters) === 0) {
            unset($parameters['max_age']);
        }

        return $parameters;
    }

    /** @return array<array-key, mixed> */
    private function requestParameters(Request $request): array
    {
        $isPost = $request->isMethod('POST');
        $isRead = $request->isMethod('GET') || $request->isMethod('HEAD');

        if (! $isPost && ! $isRead) {
            throw OAuthServerException::invalidRequest('request_method');
        }

        if ($isPost) {
            $contentType = $request->header('Content-Type');
            $mediaType = is_string($contentType)
                ? strtolower(trim(explode(';', $contentType, 2)[0]))
                : '';

            if ($mediaType !== 'application/x-www-form-urlencoded'
                || $request->files->count() > 0
                || $request->query->count() > 0
                || ($request->getQueryString() ?? '') !== '') {
                throw OAuthServerException::invalidRequest('content_type');
            }

            return $request->request->all();
        }

        if ((string) $request->getContent() !== ''
            || $request->request->count() > 0
            || $request->files->count() > 0) {
            throw OAuthServerException::invalidRequest('request_method');
        }

        return $request->query->all();
    }

    /**
     * @param  array<array-key, mixed>  $parameters
     * @return array<string, string>
     */
    private function validateParameters(Request $request, array $parameters): array
    {
        foreach (['claims', 'request', 'request_uri'] as $unsupported) {
            if (array_key_exists($unsupported, $parameters)) {
                throw OAuthServerException::invalidRequest($unsupported);
            }
        }

        foreach (['state', 'nonce'] as $preservedParameter) {
            $rawValue = $request->attributes->get(
                $preservedParameter === 'state'
                    ? PreserveOAuthParameters::STATE_ATTRIBUTE
                    : PreserveOAuthParameters::NONCE_ATTRIBUTE,
            );

            if (is_string($rawValue)) {
                if (strlen($rawValue) > self::PARAMETER_LIMITS[$preservedParameter]
                    || preg_match('//u', $rawValue) !== 1) {
                    throw OAuthServerException::invalidRequest($preservedParameter);
                }

                $parameters[$preservedParameter] = $rawValue;
            }
        }

        $validated = [];

        foreach ($parameters as $name => $value) {
            if (! is_string($name)) {
                throw OAuthServerException::invalidRequest('parameter');
            }

            if (! isset(self::PARAMETER_LIMITS[$name]) || ! is_string($value)) {
                throw OAuthServerException::invalidRequest($name === '' ? 'parameter' : $name);
            }

            if (strlen($value) > self::PARAMETER_LIMITS[$name] || preg_match('//u', $value) !== 1) {
                throw OAuthServerException::invalidRequest($name);
            }

            $validated[$name] = $value;
        }

        if (($validated['response_type'] ?? null) !== 'code') {
            throw OAuthServerException::invalidRequest('response_type');
        }

        if (($validated['client_id'] ?? '') === '') {
            throw OAuthServerException::invalidRequest('client_id');
        }

        if (($validated['state'] ?? '') === '') {
            throw OAuthServerException::invalidRequest('state');
        }

        if (array_key_exists('response_mode', $validated) && $validated['response_mode'] !== 'query') {
            throw OAuthServerException::invalidRequest('response_mode');
        }

        if (array_key_exists('id_token_hint', $validated) && $validated['id_token_hint'] === '') {
            throw OAuthServerException::invalidRequest('id_token_hint');
        }

        $request->attributes->set(PreserveOAuthParameters::NONCE_ATTRIBUTE, $validated['nonce'] ?? null);

        return $validated;
    }

    /**
     * @param  array<string, string>  $parameters
     * @return list<string>
     */
    private function promptValues(array $parameters): array
    {
        if (! array_key_exists('prompt', $parameters)) {
            return [];
        }

        $prompt = $parameters['prompt'];

        if ($prompt === '' || preg_match('/\A(?:none|login|consent)(?: (?:none|login|consent))*\z/D', $prompt) !== 1) {
            throw OAuthServerException::invalidRequest('prompt');
        }

        $values = explode(' ', $prompt);

        if (in_array('none', $values, true) && count($values) !== 1) {
            throw OAuthServerException::invalidRequest('prompt');
        }

        return $values;
    }

    /** @param array<string, string> $parameters */
    private function maximumAge(array $parameters): ?int
    {
        if (! array_key_exists('max_age', $parameters)) {
            return null;
        }

        $value = $parameters['max_age'];

        if (preg_match('/\A[0-9]{1,19}\z/D', $value) !== 1) {
            throw OAuthServerException::invalidRequest('max_age');
        }

        $maximumAge = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);

        if ($maximumAge === false) {
            throw OAuthServerException::invalidRequest('max_age');
        }

        return $maximumAge;
    }

    /** @param array<string, string> $parameters */
    private function validateIdTokenHint(
        Request $request,
        AuthorizationRequestInterface $authorization,
        array $parameters,
    ): void {
        if (! array_key_exists('id_token_hint', $parameters)) {
            return;
        }

        $subject = $this->jwtService->validateIdTokenHint(
            $parameters['id_token_hint'],
            $authorization->getClient()->getIdentifier(),
        );
        $user = $this->currentUser($request);

        if ($user !== null && ! hash_equals($this->userUuid($user) ?? '', $subject)) {
            throw OAuthServerException::invalidRequest('id_token_hint');
        }
    }

    /**
     * @param  list<string>  $prompt
     */
    private function requiresLogin(array $prompt, ?int $maximumAge, ?int $authTime): bool
    {
        if (in_array('login', $prompt, true) || $maximumAge === 0) {
            return true;
        }

        if ($maximumAge === null) {
            return false;
        }

        $now = Date::now()->getTimestamp();

        return $authTime === null || $authTime > $now + 60 || $now - $authTime > $maximumAge;
    }

    private function validateOrigin(Request $request, AuthorizationRequestInterface $authorization): void
    {
        $headers = $request->headers->all('Origin');

        if (count($headers) !== 1 || ! is_string($headers[0] ?? null)) {
            throw OAuthServerException::invalidRequest('origin');
        }

        $origin = $this->originParts($headers[0], true);
        $redirectUri = $authorization->getRedirectUri()
            ?? $this->registeredRedirectUri($authorization);
        $registeredOrigin = $redirectUri === null ? null : $this->originParts($redirectUri, false);

        if ($origin === null || $registeredOrigin === null || $origin !== $registeredOrigin) {
            throw OAuthServerException::invalidRequest('origin');
        }
    }

    /** @return array{scheme: string, host: string, port: int}|null */
    private function originParts(string $uri, bool $serializedOrigin): ?array
    {
        if ($uri === '' || strlen($uri) > 2048 || preg_match('/[\x00-\x20\x7f]/', $uri) === 1) {
            return null;
        }

        $parts = parse_url($uri);

        if (! is_array($parts)
            || ! isset($parts['scheme'], $parts['host'])
            || $parts['host'] === ''
            || array_key_exists('user', $parts)
            || array_key_exists('pass', $parts)
            || array_key_exists('fragment', $parts)
            || ($serializedOrigin && (array_key_exists('path', $parts) || array_key_exists('query', $parts)))) {
            return null;
        }

        $scheme = strtolower($parts['scheme']);
        $port = $parts['port'] ?? null;

        if ($port !== null) {
            $port = filter_var($port, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65_535]]);

            if ($port === false) {
                return null;
            }
        } else {
            $port = $scheme === 'https' ? 443 : ($scheme === 'http' ? 80 : 0);
        }

        if ($port === 0) {
            return null;
        }

        return [
            'scheme' => $scheme,
            'host' => strtolower($parts['host']),
            'port' => $port,
        ];
    }

    private function registeredRedirectUri(AuthorizationRequestInterface $authorization): ?string
    {
        $redirectUris = $authorization->getClient()->getRedirectUri();

        return is_array($redirectUris) ? ($redirectUris[0] ?? null) : $redirectUris;
    }

    /** @param array<string, string> $parameters */
    private function redirectToLogin(Request $request, array $parameters, ?string $userUuid): Response
    {
        $requestId = $this->resumeRequests->create($request, $parameters, $userUuid);
        $intendedUrl = route('oauth-provider.authorize', ['oauth_provider_resume' => $requestId], false);
        $guard = Auth::guard('web');

        if ($userUuid === null) {
            return redirect()->setIntendedUrl($intendedUrl)->route('filament.app.auth.login');
        }

        if ($request->isMethod('POST')) {
            if ($guard instanceof SessionGuard) {
                $guard->logoutCurrentDevice();
            }

            return redirect()->setIntendedUrl($intendedUrl)->route('filament.app.auth.login');
        }

        return redirect()->route('oauth-provider.reauthenticate', ['resume' => $requestId]);
    }

    private function currentUser(Request $request): ?Authenticatable
    {
        $user = $request->user();

        return $user instanceof Authenticatable ? $user : null;
    }

    private function userUuid(?Authenticatable $user): ?string
    {
        if (! $user instanceof User) {
            return null;
        }

        return (new UserEntity($user))->getIdentifier();
    }
}
