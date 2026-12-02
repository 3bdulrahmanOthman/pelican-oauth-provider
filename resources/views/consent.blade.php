<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Authorize {{ $clientName }}</title>
</head>
<body>
<main>
    <h1>Authorize {{ $clientName }}</h1>
    <p>{{ $clientName }} is requesting permission to access your Pelican account.</p>

    <section aria-labelledby="application-details">
        <h2 id="application-details">Application details</h2>
        <dl>
            <dt>Application</dt>
            <dd>{{ $clientName }}</dd>
            <dt>Redirect URL</dt>
            <dd><code>{{ $redirectUri }}</code></dd>
        </dl>
    </section>

    <form method="POST" action="{{ route('oauth-provider.consent') }}">
        @csrf
        <input type="hidden" name="request_id" value="{{ $requestId }}">

        <section aria-labelledby="requested-permissions">
            <h2 id="requested-permissions">Requested permissions</h2>
            <ul>
                @foreach ($scopes as $scope)
                    <li><code>{{ $scope }}</code></li>
                @endforeach
            </ul>
        </section>

        <p>Only approve this request if you trust the application and recognize the redirect URL.</p>
        <button type="submit" name="decision" value="deny">Deny</button>
        <button type="submit" name="decision" value="approve">Approve</button>
    </form>
</main>
</body>
</html>
