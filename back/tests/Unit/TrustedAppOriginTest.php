<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use SymSvel\Module\Auth\Browser\TrustedAppOrigin;

final class TrustedAppOriginTest extends TestCase
{
    public function testOnlyExactMappedHttpsOriginIsAccepted(): void
    {
        $guard = new TrustedAppOrigin('prod', 'https://manager.example.test');
        foreach ([null, 'null', 'https://bo.example.test', 'https://manager.example.test:8443', 'https://manager.example.test/'] as $origin) {
            $request = Request::create('https://api.example.test', 'POST');
            if ($origin !== null) {
                $request->headers->set('Origin', $origin);
            }
            self::assertFalse($guard->accepts($request));
        }
        $request = Request::create('https://api.example.test', 'POST');
        $request->headers->set('Origin', 'https://manager.example.test');
        self::assertTrue($guard->accepts($request));
        self::assertFalse($guard->usesLocalHttpCookie($request));
        $insecure = Request::create('http://api.example.test', 'POST');
        $insecure->headers->set('Origin', 'https://manager.example.test');
        self::assertFalse($guard->accepts($insecure));
    }

    public function testHttpIsRestrictedToLocalDevelopment(): void
    {
        $request = Request::create('http://backend.xt.local', 'POST');
        $request->headers->set('Origin', 'http://app.xt.local');
        self::assertTrue((new TrustedAppOrigin('dev', 'http://app.xt.local'))->usesLocalHttpCookie($request));
        self::assertFalse((new TrustedAppOrigin('prod', 'http://app.xt.local'))->accepts($request));
        $remote = Request::create('http://api.example.fr', 'POST', [], [], [], ['REMOTE_ADDR' => '192.0.2.10']);
        $remote->headers->set('Origin', 'http://app.example.fr');
        self::assertFalse((new TrustedAppOrigin('dev', 'http://app.example.fr'))->accepts($remote));
    }
}
