<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\Pages;

use Filament\Actions\DeleteAction;
use Filament\Resources\Pages\EditRecord;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
use LogicException;
use PanelAuth\OAuthProvider\Exceptions\InvalidRedirectUriException;
use PanelAuth\OAuthProvider\Exceptions\InvalidScopeException;
use PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\Actions\RotateClientSecretAction;
use PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\OAuthClientResource;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Services\OAuthClientAdministration;

final class EditOAuthClient extends EditRecord
{
    protected static string $resource = OAuthClientResource::class;

    protected function handleRecordUpdate(Model $record, array $data): Model
    {
        if (! $record instanceof OAuthClient) {
            throw new LogicException('The OAuth client record is invalid.');
        }

        try {
            app(OAuthClientAdministration::class)->update(
                $record,
                is_string($data['name'] ?? null) ? $data['name'] : '',
                is_string($data['description'] ?? null) && $data['description'] !== '' ? $data['description'] : null,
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
        } catch (LogicException) {
            throw ValidationException::withMessages([
                'data.name' => 'This client has been revoked and can no longer be changed.',
            ]);
        }

        return $record->refresh();
    }

    protected function getHeaderActions(): array
    {
        return [
            RotateClientSecretAction::make(),
            DeleteAction::make(),
        ];
    }
}
