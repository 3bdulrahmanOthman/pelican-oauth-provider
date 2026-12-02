<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\Pages;

use Filament\Notifications\Notification;
use Filament\Resources\Pages\CreateRecord;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
use PanelAuth\OAuthProvider\Exceptions\InvalidRedirectUriException;
use PanelAuth\OAuthProvider\Exceptions\InvalidScopeException;
use PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\OAuthClientResource;
use PanelAuth\OAuthProvider\Services\OAuthClientAdministration;

final class CreateOAuthClient extends CreateRecord
{
    protected static string $resource = OAuthClientResource::class;

    private ?string $generatedSecret = null;

    protected function handleRecordCreation(array $data): Model
    {
        try {
            $result = app(OAuthClientAdministration::class)->create(
                is_string($data['name'] ?? null) ? $data['name'] : '',
                is_string($data['description'] ?? null) && $data['description'] !== '' ? $data['description'] : null,
                is_bool($data['confidential'] ?? null) ? $data['confidential'] : true,
                is_array($data['redirect_uris'] ?? null) ? array_values($data['redirect_uris']) : [],
                is_array($data['scopes'] ?? null) ? array_values($data['scopes']) : [],
            );
        } catch (InvalidRedirectUriException) {
            throw ValidationException::withMessages([
                'data.redirect_uris' => 'One or more redirect URIs are invalid. Use exact HTTPS URLs without fragments or credentials.',
            ]);
        } catch (InvalidScopeException) {
            throw ValidationException::withMessages([
                'data.scopes' => 'Only the openid, profile, and email scopes are supported.',
            ]);
        } catch (InvalidArgumentException) {
            throw ValidationException::withMessages([
                'data.name' => 'The client name or description is invalid.',
            ]);
        }

        $this->generatedSecret = $result['secret'];

        return $result['client'];
    }

    protected function afterCreate(): void
    {
        if ($this->generatedSecret === null) {
            return;
        }

        Notification::make()
            ->title('Client secret — copy it now')
            ->body('This secret is shown only once and cannot be retrieved later: '.$this->generatedSecret)
            ->warning()
            ->persistent()
            ->send();
    }
}
