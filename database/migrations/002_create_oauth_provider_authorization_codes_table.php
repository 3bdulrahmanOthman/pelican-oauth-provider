<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('oauth_provider_authorization_codes', function (Blueprint $table): void {
            $table->id();
            $table->char('code_hash', 64)->unique();
            $table->foreignId('client_id')->constrained('oauth_provider_clients')->cascadeOnDelete();
            $table->unsignedInteger('user_id');
            $table->foreign('user_id')->references('id')->on('users')->cascadeOnDelete();
            $table->text('redirect_uri');
            $table->json('scopes');
            $table->string('nonce')->nullable();
            $table->timestamp('authenticated_at')->nullable();
            $table->timestamp('expires_at');
            $table->timestamp('revoked_at')->nullable();
            $table->timestamp('consumed_at')->nullable();
            $table->timestamps();

            $table->index(['client_id', 'user_id'], 'oauth_codes_client_user_index');
            $table->index('user_id', 'oauth_codes_user_index');
            $table->index(['expires_at', 'revoked_at', 'consumed_at'], 'oauth_codes_expiry_state_index');
            $table->index('revoked_at', 'oauth_codes_revoked_index');
            $table->index('consumed_at', 'oauth_codes_consumed_index');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oauth_provider_authorization_codes');
    }
};
