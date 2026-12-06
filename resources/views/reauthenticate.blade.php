<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="light dark">
    <meta name="robots" content="noindex, nofollow">
    <title>Confirm sign-in</title>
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

    <h1 id="oauth-title" class="oauth-title">Confirm sign-in</h1>
    <p class="oauth-subtitle">This authorization request requires you to sign in to Pelican again. Confirm to sign out of this device and continue to the login page.</p>

    <form method="POST" action="{{ route('oauth-provider.reauthenticate') }}" data-oauth-form>
        @csrf
        <input type="hidden" name="resume" value="{{ $resumeId }}">

        <div class="oauth-actions">
            <button type="submit" class="oauth-approve">Confirm and continue</button>
        </div>
    </form>

    <p class="oauth-foot">You will be asked to sign in again to continue.</p>
</main>
</body>
</html>
