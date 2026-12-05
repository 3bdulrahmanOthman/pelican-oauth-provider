<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Repositories;

use DateTimeImmutable;
use FilesystemIterator;
use Illuminate\Filesystem\Filesystem;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\StrictValidAt;
use Lcobucci\JWT\Validation\Validator;
use PanelAuth\OAuthProvider\Entities\ClientEntity;
use PanelAuth\OAuthProvider\Entities\ScopeEntity;
use PanelAuth\OAuthProvider\Repositories\AccessTokenRepository;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;
use PanelAuth\OAuthProvider\Tests\Support\AuthenticatedTestKeyEncryptor;
use PanelAuth\OAuthProvider\Tests\Support\TestApplication;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class AccessTokenSigningTest extends TestCase
{
    private const ISSUER = 'https://panel.example';

    private string $directory;

    private JwtKeyService $keyService;

    private AccessTokenRepository $repository;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir().'/pelican-oauth-provider-access-token-'.bin2hex(random_bytes(8));
        $this->keyService = new JwtKeyService(
            new EncryptedKeyStore($this->directory, new AuthenticatedTestKeyEncryptor, 2048, 'oauth-provider:keys', 2, new Filesystem, TestApplication::arrayLocks()),
        );
        $this->repository = new AccessTokenRepository(
            new OAuthContext,
            self::ISSUER,
            new TokenFamilyService,
            $this->keyService,
        );
    }

    protected function tearDown(): void
    {
        if (is_dir($this->directory)) {
            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($this->directory, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::CHILD_FIRST,
            );

            /** @var SplFileInfo $file */
            foreach ($iterator as $file) {
                if ($file->isDir()) {
                    rmdir($file->getPathname());
                } else {
                    unlink($file->getPathname());
                }
            }

            rmdir($this->directory);
        }
    }

    #[Test]
    public function league_access_tokens_use_the_active_key_and_rotate_the_kid(): void
    {
        $firstKid = $this->keyService->activeKey()->kid;
        $firstToken = $this->issueToken('first-token');
        $secondKid = $this->keyService->rotate();
        $secondToken = $this->issueToken('second-token');

        self::assertNotSame($firstKid, $secondKid);
        self::assertSame($firstKid, $firstToken->headers()->get('kid'));
        self::assertSame($secondKid, $secondToken->headers()->get('kid'));
        self::assertSame('RS256', $firstToken->headers()->get('alg'));
        $this->assertValidSignature($firstToken, $firstKid);
        $this->assertValidSignature($secondToken, $secondKid);
    }

    private function issueToken(string $identifier): UnencryptedToken
    {
        $entity = $this->repository->getNewToken(
            new ClientEntity(str_repeat('a', 43), 'Test client', ['https://client.example/callback'], true),
            [new ScopeEntity('openid'), new ScopeEntity('profile')],
            '00000000-0000-4000-8000-000000000001',
        );
        $entity->setIdentifier($identifier);
        $entity->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $parsed = (new Parser(new JoseEncoder))->parse($entity->toString());
        self::assertInstanceOf(UnencryptedToken::class, $parsed);

        return $parsed;
    }

    private function assertValidSignature(UnencryptedToken $token, string $kid): void
    {
        $details = openssl_pkey_get_details($this->keyService->publicKey($kid));
        self::assertIsArray($details);
        self::assertIsString($details['key']);
        $clock = new class implements ClockInterface
        {
            public function now(): DateTimeImmutable
            {
                return new DateTimeImmutable;
            }
        };

        (new Validator)->assert(
            $token,
            new SignedWith(new Sha256, InMemory::plainText($details['key'])),
            new StrictValidAt($clock),
            new IssuedBy(self::ISSUER),
        );
    }
}
