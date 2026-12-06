<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="light dark">
    <meta name="robots" content="noindex, nofollow">
    <title>Authorize {{ $clientName }}</title>
    <link rel="stylesheet" href="{{ route('oauth-provider.assets.consent') }}">
</head>
<body class="oauth-consent">
<main class="oauth-card" aria-labelledby="oauth-title">
    <div class="oauth-brand">
        <span class="oauth-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                <path d="M12 2 3 6.5v6c0 5 3.8 9.2 9 10.5 5.2-1.3 9-5.5 9-10.5v-6L12 2Z" fill="currentColor"/>
                <path d="m8.2 12 2.6 2.6L16 9.4" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
        </span>
        <span>Pelican</span>
    </div>

    <h1 id="oauth-title" class="oauth-title">Authorize {{ $clientName }}</h1>
    <p class="oauth-subtitle">{{ $clientName }} is requesting access to your Pelican account.</p>

    <section class="oauth-section" aria-labelledby="oauth-details-title">
        <h2 id="oauth-details-title" class="oauth-section-title">Application details</h2>
        <dl class="oauth-details">
            <dt>Application</dt>
            <dd>{{ $clientName }}</dd>
            <dt>Redirect URL</dt>
            <dd><code>{{ $redirectUri }}</code></dd>
        </dl>
    </section>

    <section class="oauth-section" aria-labelledby="oauth-scopes-title">
        <h2 id="oauth-scopes-title" class="oauth-section-title">Requested permissions</h2>
        <ul class="oauth-scopes">
            @foreach ($scopes as $scope)
                <li>{{ $scope }}</li>
            @endforeach
        </ul>
    </section>

    <p class="oauth-note">Only approve this request if you trust the application and recognize the redirect URL.</p>

    <form method="POST" action="{{ route('oauth-provider.consent') }}" data-oauth-form>
        @csrf
        <input type="hidden" name="request_id" value="{{ $requestId }}">

        <div class="oauth-actions">
            <button type="submit" name="decision" value="deny" class="oauth-deny" formnovalidate>Deny</button>
            <button type="submit" name="decision" value="approve" class="oauth-approve">Approve</button>
        </div>
    </form>

    <p class="oauth-foot">You will be returned to the application after you decide.</p>
</main>
</body>
</html>
