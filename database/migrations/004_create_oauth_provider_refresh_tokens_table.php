<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('oauth_provider_refresh_tokens', function (Blueprint $table): void {
            $table->id();
            $table->char('token_hash', 64)->unique();
            $table->foreignId('client_id')->constrained('oauth_provider_clients')->cascadeOnDelete();
            $table->unsignedInteger('user_id');
            $table->foreign('user_id')->references('id')->on('users')->cascadeOnDelete();
            $table->uuid('refresh_family_id');
            $table->json('scopes');
            $table->timestamp('expires_at');
            $table->timestamp('revoked_at')->nullable();
            $table->timestamp('rotated_at')->nullable();
            $table->timestamps();

            $table->index(['client_id', 'user_id'], 'oauth_refresh_tokens_client_user_index');
            $table->index('user_id', 'oauth_refresh_tokens_user_index');
            $table->index('refresh_family_id', 'oauth_refresh_tokens_family_index');
            $table->index(['expires_at', 'revoked_at'], 'oauth_refresh_tokens_expiry_index');
            $table->index('rotated_at', 'oauth_refresh_tokens_rotated_index');
            $table->index('revoked_at', 'oauth_refresh_tokens_revoked_index');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oauth_provider_refresh_tokens');
    }
};
