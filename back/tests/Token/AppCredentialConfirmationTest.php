<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Tests\Token;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Schema\Schema;
use PHPUnit\Framework\TestCase;
use SymSvel\Module\Auth\Identity\AppCredentialConfirmation;
use SymSvel\Module\Auth\Identity\AppPasswordConfirmation;
use SymSvel\Module\Auth\Identity\AppFactorConfirmation;
use SymSvel\Module\Auth\Identity\ContextIdentityProvider;
use SymSvel\Module\Auth\Identity\ContextOwnedIdentity;
use SymSvel\Module\Auth\Identity\PasswordPrincipal;
use SymSvel\Module\Auth\Identity\PasswordResetLimiter;
use SymSvel\Module\Auth\Identity\TransactionalPrincipalStatus;
use SymSvel\Module\Auth\Identity\SecondFactorChallenge;
use SymSvel\Module\Auth\Identity\SecondFactorVerified;
use SymSvel\Module\Auth\Schema\AuthTokenSchema;
use SymSvel\Module\Auth\Schema\PasswordResetLimitSchema;
use SymSvel\Module\Auth\Token\AccessTokenVerifier;
use SymSvel\Module\Auth\Token\DbalTokenStore;
use SymSvel\Module\Auth\Token\TokenFactory;
use SymSvel\Module\Auth\Token\TokenIssuer;
use SymSvel\Module\Auth\Token\TokenSubject;

final class AppCredentialConfirmationTest extends TestCase
{
    public function testCurrentSessionPasswordAndFactorAreRequiredInMutationTransaction(): void
    {
        $db = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true]);
        $schema = new Schema();
        AuthTokenSchema::apply($schema);
        PasswordResetLimitSchema::apply($schema);
        foreach ($schema->toSql($db->getDatabasePlatform()) as $sql) $db->executeStatement($sql);
        $db->executeStatement('CREATE TABLE fixture_mutations (user_id INTEGER NOT NULL)');
        $store = new DbalTokenStore($db);
        $owner = new class($db) implements PasswordPrincipal, TransactionalPrincipalStatus, ContextOwnedIdentity, AppPasswordConfirmation {
            public bool $active = true;
            public bool $locked = false;
            public function __construct(private Connection $db) {}
            public function authContext(): string { return 'app'; }
            public function authenticate(string $context, string $identifier, string $password): ?TokenSubject
            { throw new \LogicException('Must not use cached password login.'); }
            public function isActive(TokenSubject $subject): bool { return $this->active; }
            public function lockActive(TokenSubject $subject): bool
            { $this->locked = $this->db->isTransactionActive(); return $this->active && $this->locked; }
            public function confirmAppPassword(TokenSubject $subject, string $password): bool
            { return $this->locked && $this->db->isTransactionActive() && $subject->id === 7 && $password === 'local-password'; }
        };
        $factor = new class($db) implements AppFactorConfirmation {
            public function __construct(private Connection $db) {}
            public function begin(TokenSubject $subject, \DateTimeImmutable $now): ?SecondFactorChallenge
            { throw new \LogicException('No login challenge.'); }
            public function complete(string $context, string $challenge, string $code, \DateTimeImmutable $now): ?SecondFactorVerified
            { throw new \LogicException('No login completion.'); }
            public function confirmAppFactor(TokenSubject $subject, ?string $code, \DateTimeImmutable $now): bool
            { return $this->db->isTransactionActive() && $subject->id === 7 && $code === '123456'; }
        };
        $identities = new ContextIdentityProvider([$owner]);
        $service = new AppCredentialConfirmation(new AccessTokenVerifier($store), $store, $identities,
            new PasswordResetLimiter($db, str_repeat('s', 32)), [$factor]);
        $now = new \DateTimeImmutable('2026-11-29T12:00:00Z');
        $subject = new TokenSubject('app', 7);
        $issuer = new TokenIssuer($store, new TokenFactory());
        $pair = $issuer->issue($subject, $now);
        $bo = $issuer->issue(new TokenSubject('bo', 7), $now);
        $operation = static function (TokenSubject $verified) use ($db): bool {
            self::assertTrue($db->isTransactionActive());
            self::assertSame('app', $verified->context);
            $db->insert('fixture_mutations', ['user_id' => $verified->id]);
            return true;
        };
        $ip = '127.0.0.1';
        self::assertFalse($service->execute($bo->access->raw, 'local-password', '123456', $ip, $now, $operation));
        self::assertFalse($service->execute($pair->access->raw, 'wrong', '123456', $ip, $now, $operation));
        self::assertFalse($service->execute($pair->access->raw, 'local-password', '123456', $ip, $now, $operation));
        self::assertFalse($service->execute($pair->access->raw, 'local-password', null, $ip, $now->modify('+30 seconds'), $operation));
        self::assertTrue($service->execute($pair->access->raw, 'local-password', '123456', $ip, $now->modify('+60 seconds'), $operation));
        self::assertSame(1, (int) $db->fetchOne('SELECT COUNT(*) FROM fixture_mutations'));
        self::assertSame(2, (int) $db->fetchOne('SELECT COUNT(*) FROM symsvel_auth_access_tokens'));
        $owner->active = false;
        self::assertFalse($service->execute($pair->access->raw, 'local-password', '123456', $ip, $now->modify('+90 seconds'), $operation));
        $owner->active = true;
        $store->revokeSubject($subject, $now->modify('+100 seconds'));
        self::assertFalse($service->execute($pair->access->raw, 'local-password', '123456', $ip, $now->modify('+120 seconds'), $operation));
        self::assertSame(1, (int) $db->fetchOne('SELECT COUNT(*) FROM fixture_mutations'));
    }
}
