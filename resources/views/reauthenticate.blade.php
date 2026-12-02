<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Confirm sign-in</title>
</head>
<body>
<main>
    <h1>Confirm sign-in</h1>
    <p>This authorization request requires you to sign in to Pelican again. Confirm to sign out of this device and continue to the login page.</p>

    <form method="POST" action="{{ route('oauth-provider.reauthenticate') }}">
        @csrf
        <input type="hidden" name="resume" value="{{ $resumeId }}">
        <button type="submit">Confirm and continue</button>
    </form>
</main>
</body>
</html>
