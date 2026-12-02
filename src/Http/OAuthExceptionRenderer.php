<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http;

use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use League\OAuth2\Server\Exception\OAuthServerException;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Throwable;

final readonly class OAuthExceptionRenderer
{
    public function __construct(
        private ExceptionHandler $handler,
        private OAuthErrorResponder $errorResponder,
    ) {}

    public function render(Request $request, Throwable $exception): Response
    {
        if ($exception instanceof OAuthServerException) {
            return $this->errorResponder->toLaravel($exception);
        }

        if ($exception instanceof AuthenticationException || $exception instanceof HttpExceptionInterface) {
            return $this->handler->render($request, $exception);
        }

        Log::error('OAuth provider request failed.', ['exception' => $exception::class]);

        return $this->errorResponder->toLaravel(OAuthServerException::serverError('unexpected'));
    }
}
