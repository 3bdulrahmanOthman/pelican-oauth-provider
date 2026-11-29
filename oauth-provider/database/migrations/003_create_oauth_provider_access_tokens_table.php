<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('oauth_provider_access_tokens', function (Blueprint $table): void {
            $table->id();
            $table->char('jti_hash', 64)->unique();
            $table->foreignId('client_id')->constrained('oauth_provider_clients')->cascadeOnDelete();
            $table->unsignedInteger('user_id');
            $table->foreign('user_id')->references('id')->on('users')->cascadeOnDelete();
            $table->foreignId('authorization_code_id')->nullable()->constrained('oauth_provider_authorization_codes')->nullOnDelete();
            $table->uuid('refresh_family_id');
            $table->json('scopes');
            $table->string('nonce')->nullable();
            $table->timestamp('authenticated_at')->nullable();
            $table->timestamp('expires_at');
            $table->timestamp('revoked_at')->nullable();
            $table->timestamps();

            $table->index(['client_id', 'user_id'], 'oauth_access_tokens_client_user_index');
            $table->index('user_id', 'oauth_access_tokens_user_index');
            $table->index('authorization_code_id', 'oauth_access_tokens_code_index');
            $table->index('refresh_family_id', 'oauth_access_tokens_family_index');
            $table->index(['expires_at', 'revoked_at'], 'oauth_access_tokens_expiry_index');
            $table->index('revoked_at', 'oauth_access_tokens_revoked_index');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oauth_provider_access_tokens');
    }
};
