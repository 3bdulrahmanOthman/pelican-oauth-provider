<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('oauth_provider_clients', function (Blueprint $table): void {
            $table->id();
            $clientId = $table->string('client_id', 43);

            if (in_array(Schema::getConnection()->getDriverName(), ['mysql', 'mariadb'], true)) {
                $clientId->collation('utf8mb4_bin');
            }

            $clientId->unique();
            $table->string('name');
            $table->text('description')->nullable();
            $table->boolean('confidential')->default(true);
            $table->char('secret_hash', 64)->nullable();
            $table->json('redirect_uris');
            $table->json('scopes');
            $table->timestamp('revoked_at')->nullable();
            $table->timestamps();

            $table->index('revoked_at', 'oauth_clients_revoked_index');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oauth_provider_clients');
    }
};
