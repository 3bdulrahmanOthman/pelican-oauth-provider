<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient;

use BackedEnum;
use Filament\Actions\BulkActionGroup;
use Filament\Actions\DeleteAction;
use Filament\Actions\DeleteBulkAction;
use Filament\Actions\EditAction;
use Filament\Forms\Components\Select;
use Filament\Forms\Components\TagsInput;
use Filament\Forms\Components\Textarea;
use Filament\Forms\Components\TextInput;
use Filament\Forms\Components\Toggle;
use Filament\Resources\Resource;
use Filament\Schemas\Schema;
use Filament\Tables\Columns\IconColumn;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Table;
use PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\Actions\RotateClientSecretAction;
use PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\Pages\CreateOAuthClient;
use PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\Pages\EditOAuthClient;
use PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\Pages\ListOAuthClients;
use PanelAuth\OAuthProvider\Models\OAuthClient;

final class OAuthClientResource extends Resource
{
    protected static ?string $model = OAuthClient::class;

    protected static ?string $slug = 'oauth-clients';

    protected static string|BackedEnum|null $navigationIcon = 'tabler-key';

    protected static ?string $navigationLabel = 'OAuth Clients';

    protected static ?string $modelLabel = 'OAuth client';

    protected static ?string $pluralModelLabel = 'OAuth clients';

    public static function form(Schema $schema): Schema
    {
        return $schema->components([
            TextInput::make('name')
                ->required()
                ->maxLength(255),
            Textarea::make('description')
                ->maxLength(2000)
                ->rows(3),
            Toggle::make('confidential')
                ->label('Confidential client')
                ->helperText('Confidential clients authenticate with a secret. Public clients rely on PKCE alone. This cannot be changed after creation.')
                ->default(true)
                ->disabled(static fn (string $operation): bool => $operation === 'edit')
                ->dehydrated(static fn (string $operation): bool => $operation !== 'edit'),
            TagsInput::make('redirect_uris')
                ->label('Redirect URIs')
                ->required()
                ->placeholder('https://app.example/callback')
                ->helperText('Exact HTTPS callback URLs. Loopback HTTP is only accepted when the development setting is enabled.'),
            Select::make('scopes')
                ->multiple()
                ->required()
                ->options([
                    'openid' => 'openid',
                    'profile' => 'profile',
                    'email' => 'email',
                ]),
        ]);
    }

    public static function table(Table $table): Table
    {
        return $table
            ->columns([
                TextColumn::make('name')
                    ->searchable()
                    ->sortable(),
                TextColumn::make('client_id')
                    ->label('Client ID')
                    ->copyable()
                    ->searchable()
                    ->toggleable(isToggledHiddenByDefault: true),
                IconColumn::make('confidential')
                    ->boolean(),
                TextColumn::make('scopes')
                    ->badge(),
                TextColumn::make('revoked_at')
                    ->label('Status')
                    ->badge()
                    ->formatStateUsing(static fn (mixed $state): string => $state === null ? 'Active' : 'Revoked')
                    ->color(static fn (mixed $state): string => $state === null ? 'success' : 'danger'),
                TextColumn::make('created_at')
                    ->dateTime()
                    ->sortable()
                    ->toggleable(isToggledHiddenByDefault: true),
            ])
            ->recordActions([
                EditAction::make()
                    ->visible(static fn (OAuthClient $record): bool => ! $record->isRevoked()),
                RotateClientSecretAction::make(),
                DeleteAction::make(),
            ])
            ->toolbarActions([
                BulkActionGroup::make([
                    DeleteBulkAction::make(),
                ]),
            ]);
    }

    public static function getPages(): array
    {
        return [
            'index' => ListOAuthClients::route('/'),
            'create' => CreateOAuthClient::route('/create'),
            'edit' => EditOAuthClient::route('/{record}/edit'),
        ];
    }
}
