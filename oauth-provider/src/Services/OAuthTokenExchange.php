<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Throwable;

final class OAuthTokenExchange
{
    public function __construct(
        private readonly OAuthContext $context,
        private readonly OAuthReplayRevocationService $replayRevocationService,
    ) {}

    /**
     * @template T
     *
     * @param  callable(): T  $callback
     * @return T
     */
    public function run(callable $callback): mixed
    {
        $this->context->reset();

        try {
            $result = DB::transaction(fn (): mixed => $callback(), 1);
        } catch (Throwable $exception) {
            try {
                $this->replayRevocationService->revokePending(
                    $this->context->pendingRefreshFamilies(),
                    $this->context->pendingAuthorizationCodes(),
                );
            } catch (Throwable $revocationException) {
                try {
                    Log::error('OAuth replay revocation failed after an exchange error.', [
                        'exception' => $revocationException::class,
                    ]);
                } catch (Throwable) {
                    // Logging must not replace the original protocol exception either.
                }
            } finally {
                $this->context->reset();
            }

            throw $exception;
        }

        $this->context->reset();

        return $result;
    }
}
