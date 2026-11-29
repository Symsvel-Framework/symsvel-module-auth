<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Tests\Token;

use PHPUnit\Framework\TestCase;
use SymSvel\Module\Auth\Identity\ExternalAppIdentityProvider;
use SymSvel\Module\Auth\Identity\ExternalAppLogin;
use SymSvel\Module\Auth\Identity\ExternalAppGrant;
use SymSvel\Module\Auth\Identity\ExternalAppProviders;
use SymSvel\Module\Auth\Identity\GuardedLoginSecondFactorInterface;
use SymSvel\Module\Auth\Identity\LoginSecondFactorInterface;
use SymSvel\Module\Auth\Identity\PasswordLogin;
use SymSvel\Module\Auth\Identity\PasswordPrincipal;
use SymSvel\Module\Auth\Identity\SecondFactorChallenge;
use SymSvel\Module\Auth\Identity\SecondFactorVerified;
use SymSvel\Module\Auth\Identity\TransactionalPrincipalStatus;
use SymSvel\Module\Auth\Token\TokenFactory;
use SymSvel\Module\Auth\Token\TokenIssuer;
use SymSvel\Module\Auth\Token\TokenPair;
use SymSvel\Module\Auth\Token\TokenSubject;

final class ExternalAppLoginTest extends TestCase
{
    public function testOnlyAConsumedVerifiedAppIdentityCanEnterTheNativeSessionFlow(): void
    {
        $store = new InMemoryTokenStore();
        $principal = new class implements PasswordPrincipal, TransactionalPrincipalStatus {
            public bool $active = true;
            public bool $locked = true;
            public function authenticate(string $context, string $identifier, string $password): ?TokenSubject
            { throw new \LogicException('Password authentication must not be used.'); }
            public function isActive(TokenSubject $subject): bool { return $this->active; }
            public function lockActive(TokenSubject $subject): bool { return $this->locked; }
        };
        $provider = new class implements ExternalAppIdentityProvider {
            public ?TokenSubject $subject = null;
            public int $calls = 0;
            public bool $allowed = true;
            public function providerId(): string { return 'fixture'; }
            public function redeem(string $code, string $state, string $browserProof, \DateTimeImmutable $now): ?ExternalAppGrant
            { ++$this->calls; return $this->subject === null ? null : new ExternalAppGrant('fixture', $this->subject, str_repeat('a', 64)); }
            public function allows(TokenSubject $subject, string $reference, \DateTimeImmutable $now): bool
            { return $this->allowed; }
        };
        $login = new PasswordLogin($principal, new TokenIssuer($store, new TokenFactory()));
        $registry = new ExternalAppProviders([$provider]);
        $external = new ExternalAppLogin($login, $registry);
        $now = new \DateTimeImmutable('2026-11-29T10:00:00Z');
        $proof = str_repeat('a', 43);
        self::assertNull($external->login('unknown', 'code', $proof, $proof, $now));
        self::assertNull($external->login('fixture', 'code', 'bad', $proof, $now));
        self::assertSame(0, $provider->calls);
        self::assertNull($external->login('fixture', 'code', $proof, $proof, $now));
        $provider->subject = new TokenSubject('bo', 7);
        self::assertNull($external->login('fixture', 'code', $proof, $proof, $now));
        $provider->subject = new TokenSubject('app', 7);
        $principal->active = false;
        self::assertNull($external->login('fixture', 'code', $proof, $proof, $now));
        $principal->active = true;
        $principal->locked = false;
        self::assertNull($external->login('fixture', 'code', $proof, $proof, $now));
        self::assertSame([], $store->operations);
        $principal->locked = true;
        $provider->allowed = false;
        self::assertNull($external->login('fixture', 'code', $proof, $proof, $now));
        self::assertSame([], $store->operations);
        $provider->allowed = true;
        self::assertInstanceOf(TokenPair::class, $external->login('fixture', 'code', $proof, $proof, $now));
        self::assertSame(['save'], $store->operations);

        $factor = new class implements LoginSecondFactorInterface {
            public function begin(TokenSubject $subject, \DateTimeImmutable $now): ?SecondFactorChallenge
            { return new SecondFactorChallenge(str_repeat('A', 43), $now->modify('+5 minutes')); }
            public function complete(string $context, string $challenge, string $code, \DateTimeImmutable $now): ?SecondFactorVerified
            { return null; }
        };
        $legacy = new ExternalAppLogin(new PasswordLogin($principal, new TokenIssuer($store, new TokenFactory()), [$factor]), $registry);
        self::assertNull($legacy->login('fixture', 'code', $proof, $proof, $now));
        $guarded = new class implements GuardedLoginSecondFactorInterface {
            public function begin(TokenSubject $subject, \DateTimeImmutable $now): ?SecondFactorChallenge
            { throw new \LogicException('External grant must not use password challenge.'); }
            public function beginExternal(ExternalAppGrant $grant, \DateTimeImmutable $now): SecondFactorChallenge|false|null
            { return new SecondFactorChallenge(str_repeat('A', 43), $now->modify('+5 minutes')); }
            public function complete(string $context, string $challenge, string $code, \DateTimeImmutable $now): ?SecondFactorVerified
            { return null; }
        };
        $external = new ExternalAppLogin(new PasswordLogin($principal, new TokenIssuer($store, new TokenFactory()), [$guarded]), $registry);
        self::assertInstanceOf(SecondFactorChallenge::class, $external->login('fixture', 'code', $proof, $proof, $now));
        self::assertSame(['save'], $store->operations, 'No second session before 2FA.');
        $this->expectException(\LogicException::class);
        new ExternalAppProviders([$provider, $provider]);
    }
}
