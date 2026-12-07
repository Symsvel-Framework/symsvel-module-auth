<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use SymSvel\Module\Auth\Identity\AuthenticatedTokenResolver;
use SymSvel\Module\Auth\Identity\PrincipalStatus;
use SymSvel\Module\Auth\Identity\RequestPrincipalResolver;
use SymSvel\Module\Auth\Token\AccessTokenLookup;
use SymSvel\Module\Auth\Token\AccessTokenRecord;
use SymSvel\Module\Auth\Token\AccessTokenVerifier;
use SymSvel\Module\Auth\Token\TokenSubject;

final class RequestPrincipalResolverTest extends TestCase
{
    public function testRequestContractRetainsScopeExpiryAndPrincipalStatus(): void
    {
        $now = new \DateTimeImmutable('2026-12-07T12:00:00Z');
        $raw = str_repeat('a', 43);
        $subject = new TokenSubject('bo', 7);
        $lookup = $this->createStub(AccessTokenLookup::class);
        $lookup->method('findAccessByHash')->willReturnCallback(static fn (string $hash) =>
            $hash === hash('sha256', $raw) ? new AccessTokenRecord($subject, $now->modify('+1 minute'), null) : null);
        $active = true;
        $status = $this->createStub(PrincipalStatus::class);
        $status->method('isActive')->willReturnCallback(function (TokenSubject $candidate) use (&$active): bool {
            return $active && $candidate->id === 7;
        });
        $resolver = new AuthenticatedTokenResolver(new AccessTokenVerifier($lookup), $status);
        self::assertInstanceOf(RequestPrincipalResolver::class, $resolver);
        $request = Request::create('/');
        self::assertNull($resolver->resolveRequest($request, 'bo', $now));
        $request->headers->set('Authorization', ['Bearer '.$raw, 'Bearer '.$raw]);
        self::assertNull($resolver->resolveRequest($request, 'bo', $now));
        $request->headers->set('Authorization', 'Bearer '.$raw);
        self::assertSame($subject, $resolver->resolveRequest($request, 'bo', $now));
        self::assertNull($resolver->resolveRequest($request, 'app', $now));
        self::assertNull($resolver->resolveRequest($request, 'front', $now));
        self::assertNull($resolver->resolveRequest($request, 'bo', $now->modify('+1 minute')));
        $active = false;
        self::assertNull($resolver->resolveRequest($request, 'bo', $now));
        $request->headers->set('Authorization', 'Bearer malformed');
        self::assertNull($resolver->resolveRequest($request, 'bo', $now));
    }
}
