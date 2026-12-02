<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('oauth_provider_token_families', function (Blueprint $table): void {
            $table->id();
            $table->uuid('refresh_family_id')->unique();
            $table->foreignId('client_id')->constrained('oauth_provider_clients')->cascadeOnDelete();
            $table->unsignedInteger('user_id');
            $table->foreign('user_id')->references('id')->on('users')->cascadeOnDelete();
            $table->foreignId('authorization_code_id')->nullable()->constrained('oauth_provider_authorization_codes')->nullOnDelete();
            $table->timestamp('revoked_at')->nullable();
            $table->timestamps();

            $table->index(['client_id', 'user_id'], 'oauth_token_families_client_user_index');
            $table->index('user_id', 'oauth_token_families_user_index');
            $table->index('authorization_code_id', 'oauth_token_families_code_index');
            $table->index('revoked_at', 'oauth_token_families_revoked_index');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oauth_provider_token_families');
    }
};
