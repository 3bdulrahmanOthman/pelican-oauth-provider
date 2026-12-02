<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\Actions;

use Filament\Actions\Action;
use Filament\Notifications\Notification;
use InvalidArgumentException;
use LogicException;
use PanelAuth\OAuthProvider\Exceptions\InvalidClientSecretException;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Services\OAuthClientAdministration;

final class RotateClientSecretAction extends Action
{
    public static function getDefaultName(): ?string
    {
        return 'rotateSecret';
    }

    protected function setUp(): void
    {
        parent::setUp();

        $this->label('Rotate secret');
        $this->icon('tabler-refresh');
        $this->color('warning');
        $this->authorize('rotateSecret');
        $this->visible(static fn (OAuthClient $record): bool => $record->isConfidential() && ! $record->isRevoked());
        $this->requiresConfirmation();
        $this->modalHeading('Rotate client secret');
        $this->modalDescription(
            'This revokes the access tokens, refresh tokens, and pending authorization codes issued to this client. '
            .'A token request already in flight with the old secret may complete; any surviving access token expires within one hour. '
            .'Signed-in users must authorize again. The new secret is shown only once.',
        );
        $this->modalSubmitActionLabel('Rotate and revoke tokens');
        $this->successNotificationTitle(null);

        $this->action(static function (OAuthClient $record): void {
            try {
                $secret = app(OAuthClientAdministration::class)->rotateSecret($record);
            } catch (InvalidClientSecretException|InvalidArgumentException|LogicException) {
                Notification::make()
                    ->title('Secret rotation failed')
                    ->body('This client cannot rotate its secret in its current state.')
                    ->danger()
                    ->send();

                return;
            }

            Notification::make()
                ->title('New client secret — copy it now')
                ->body('Previous tokens for this client were revoked. This secret is shown only once: '.$secret)
                ->warning()
                ->persistent()
                ->send();
        });
    }
}
