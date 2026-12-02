<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http;

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class Psr7HttpAdapter
{
    private readonly Psr17Factory $factory;

    public function __construct()
    {
        $this->factory = new Psr17Factory;
    }

    public function fromLaravel(Request $request): ServerRequestInterface
    {
        $headers = [];

        foreach ($request->headers->all() as $name => $values) {
            $headers[$name] = $values;
        }

        $protocol = $request->server->get('SERVER_PROTOCOL', '1.1');
        $protocol = is_string($protocol) ? (str_starts_with($protocol, 'HTTP/') ? substr($protocol, 5) : $protocol) : '1.1';

        return (new ServerRequest(
            $request->getMethod(),
            $this->factory->createUri($request->getUri()),
            $headers,
            (string) $request->getContent(),
            $protocol,
            $request->server->all(),
        ))
            ->withQueryParams($request->query->all())
            ->withParsedBody($request->request->all())
            ->withCookieParams($request->cookies->all());
    }

    public function toLaravel(ResponseInterface $response): Response
    {
        $headers = [];

        foreach ($response->getHeaders() as $name => $values) {
            $headers[$name] = $values;
        }

        return new Response((string) $response->getBody(), $response->getStatusCode(), $headers);
    }
}
