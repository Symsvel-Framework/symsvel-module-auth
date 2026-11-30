<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use SymSvel\Module\Auth\Browser\TrustedAppOrigin;
use SymSvel\Module\Auth\Controller\AppBrowserSessionController;
use SymSvel\Module\Auth\Identity\PasswordLogin;
use SymSvel\Module\Auth\Token\IssuedToken;
use SymSvel\Module\Auth\Token\TokenLogout;
use SymSvel\Module\Auth\Token\TokenPair;
use SymSvel\Module\Auth\Token\TokenRotation;

final class AppBrowserSessionControllerTest extends TestCase
{
    private function controller(): AppBrowserSessionController
    {
        $blank = static fn (string $class): object => (new \ReflectionClass($class))->newInstanceWithoutConstructor();
        return new AppBrowserSessionController(
            new TrustedAppOrigin('prod', 'https://app.example.test'),
            $blank(PasswordLogin::class),
            $blank(TokenRotation::class),
            $blank(TokenLogout::class),
        );
    }

    private static function request(string $operation, ?string $origin = 'https://app.example.test'): Request
    {
        $request = Request::create('https://api.example.test/apiopen/auth/browser/'.$operation, 'POST', [], [], [], [
            'CONTENT_TYPE' => 'application/json',
        ], '{}');
        if ($origin !== null) {
            $request->headers->set('Origin', $origin);
        }
        return $request;
    }

    public function testMissingOrUntrustedOriginCannotAccessAnyBrowserSessionEndpoint(): void
    {
        $controller = $this->controller();
        foreach ([null, 'https://bo.example.test'] as $origin) {
            self::assertSame(403, $controller->login(self::request('login', $origin))->getStatusCode());
            self::assertSame(403, $controller->external(self::request('external/fixture', $origin), 'fixture')->getStatusCode());
            self::assertSame(403, $controller->refresh(self::request('refresh', $origin))->getStatusCode());
            self::assertSame(403, $controller->logout(self::request('logout', $origin))->getStatusCode());
        }
    }

    public function testRefreshRequiresCookieAndLogoutClearsIt(): void
    {
        $controller = $this->controller();
        $unauthorized = $controller->refresh(self::request('refresh'));
        self::assertSame(401, $unauthorized->getStatusCode());
        $cookie = $unauthorized->headers->getCookies()[0];
        self::assertSame('__Host-symsvel-app-refresh', $cookie->getName());
        self::assertTrue($cookie->isHttpOnly());
        self::assertTrue($cookie->isSecure());
        self::assertSame('/', $cookie->getPath());
        self::assertSame('strict', strtolower((string) $cookie->getSameSite()));
        self::assertNull($cookie->getDomain());
        self::assertSame(204, $controller->logout(self::request('logout'))->getStatusCode());
    }

    public function testLoginRejectsMalformedBodyWithoutTouchingCredentials(): void
    {
        self::assertSame(400, $this->controller()->login(self::request('login'))->getStatusCode());
        self::assertSame(400, $this->controller()->external(self::request('external/fixture'), 'fixture')->getStatusCode());
    }

    public function testBrowserTokenJsonDoesNotExposeRefreshSecret(): void
    {
        $now = new \DateTimeImmutable('2099-01-01T00:00:00Z');
        $pair = new TokenPair(
            'app', 'family', new IssuedToken(str_repeat('a', 43), 'hash1', $now),
            new IssuedToken(str_repeat('b', 43), 'hash2', $now),
        );
        $method = new \ReflectionMethod(AppBrowserSessionController::class, 'pairResponse');
        $response = $method->invoke($this->controller(), $pair, self::request('login'));
        self::assertSame(200, $response->getStatusCode());
        self::assertStringNotContainsString(str_repeat('b', 43), (string) $response->getContent());
        self::assertArrayNotHasKey('refresh_token', json_decode((string) $response->getContent(), true, 8, JSON_THROW_ON_ERROR));
        self::assertTrue($response->headers->hasCacheControlDirective('no-store'));
        $cookie = $response->headers->getCookies()[0];
        self::assertSame(str_repeat('b', 43), $cookie->getValue());
        self::assertTrue($cookie->isHttpOnly());
        self::assertTrue($cookie->isSecure());
        self::assertSame('strict', strtolower((string) $cookie->getSameSite()));
    }

    public function testDevLocalHttpUsesNonSecureHostOnlyCookieWithoutHostPrefix(): void
    {
        $workspace = sys_get_temp_dir().'/symsvel-cookie-http-'.bin2hex(random_bytes(6));
        mkdir($workspace.'/.symsvel', 0700, true);
        mkdir($workspace.'/backend', 0700);
        try {
            file_put_contents($workspace.'/.symsvel/project.json', '{"schema":1,"local_domain":"xt.localhost"}');
            $blank = static fn (string $class): object => (new \ReflectionClass($class))->newInstanceWithoutConstructor();
            $controller = new AppBrowserSessionController(
                new TrustedAppOrigin('dev', 'http://app.xt.localhost'),
                $blank(PasswordLogin::class),
                $blank(TokenRotation::class),
                $blank(TokenLogout::class),
            );
            $request = Request::create('http://backend.xt.localhost/apiopen/auth/browser/refresh', 'POST');
            $request->headers->set('Origin', 'http://app.xt.localhost');
            $unauthorized = $controller->refresh($request);
            self::assertSame(401, $unauthorized->getStatusCode());
            $cookie = $unauthorized->headers->getCookies()[0];
            self::assertSame('symsvel-app-refresh-local', $cookie->getName());
            self::assertFalse($cookie->isSecure());
            self::assertTrue($cookie->isHttpOnly());
            self::assertSame('strict', strtolower((string) $cookie->getSameSite()));
            self::assertNull($cookie->getDomain());
            self::assertSame('/', $cookie->getPath());

            $now = new \DateTimeImmutable('2099-01-01T00:00:00Z');
            $pair = new TokenPair(
                'app', 'family', new IssuedToken(str_repeat('a', 43), 'hash1', $now),
                new IssuedToken(str_repeat('b', 43), 'hash2', $now),
            );
            $response = (new \ReflectionMethod(AppBrowserSessionController::class, 'pairResponse'))
                ->invoke($controller, $pair, $request);
            self::assertSame('symsvel-app-refresh-local', $response->headers->getCookies()[0]->getName());
            self::assertFalse($response->headers->getCookies()[0]->isSecure());
            self::assertStringNotContainsString(str_repeat('b', 43), (string) $response->getContent());
        } finally {
            @unlink($workspace.'/.symsvel/project.json');
            rmdir($workspace.'/backend');
            rmdir($workspace.'/.symsvel');
            rmdir($workspace);
        }
    }

}
