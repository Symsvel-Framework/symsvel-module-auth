<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Tests\Token;

use PHPUnit\Framework\TestCase;
use SymSvel\Module\Auth\Identity\ExternalAppIdentityProvider;
use SymSvel\Module\Auth\Identity\ExternalAppLogin;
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
            public function providerId(): string { return 'fixture'; }
            public function redeem(string $code, string $state, string $browserProof, \DateTimeImmutable $now): ?TokenSubject
            { ++$this->calls; return $this->subject; }
        };
        $login = new PasswordLogin($principal, new TokenIssuer($store, new TokenFactory()));
        $external = new ExternalAppLogin($login, [$provider]);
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
        self::assertInstanceOf(TokenPair::class, $external->login('fixture', 'code', $proof, $proof, $now));
        self::assertSame(['save'], $store->operations);

        $factor = new class implements LoginSecondFactorInterface {
            public function begin(TokenSubject $subject, \DateTimeImmutable $now): ?SecondFactorChallenge
            { return new SecondFactorChallenge(str_repeat('A', 43), $now->modify('+5 minutes')); }
            public function complete(string $context, string $challenge, string $code, \DateTimeImmutable $now): ?SecondFactorVerified
            { return null; }
        };
        $external = new ExternalAppLogin(new PasswordLogin($principal, new TokenIssuer($store, new TokenFactory()), [$factor]), [$provider]);
        self::assertInstanceOf(SecondFactorChallenge::class, $external->login('fixture', 'code', $proof, $proof, $now));
        self::assertSame(['save'], $store->operations, 'No second session before 2FA.');
        $this->expectException(\LogicException::class);
        new ExternalAppLogin($login, [$provider, $provider]);
    }
}
