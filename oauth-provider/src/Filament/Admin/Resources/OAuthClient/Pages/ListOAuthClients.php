<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\Pages;

use Filament\Resources\Pages\ListRecords;
use PanelAuth\OAuthProvider\Filament\Admin\Resources\OAuthClient\OAuthClientResource;

final class ListOAuthClients extends ListRecords
{
    protected static string $resource = OAuthClientResource::class;
}
