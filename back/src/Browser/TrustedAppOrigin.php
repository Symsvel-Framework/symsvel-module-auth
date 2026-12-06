<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Browser;

use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;

/** Exact App origin from Setup; never infer trust from Host or BO settings. */
final readonly class TrustedAppOrigin
{
    public function __construct(
        #[Autowire('%kernel.environment%')] private string $environment = 'prod',
        private ?string $explicitOrigin = null,
    ) {
    }

    public function accepts(Request $request): bool
    {
        $expected = $this->explicitOrigin
            ?? ($_SERVER['SYMSVEL_APP_ORIGIN'] ?? $_ENV['SYMSVEL_APP_ORIGIN'] ?? getenv('SYMSVEL_APP_ORIGIN'));
        $given = $request->headers->get('Origin');
        if (!is_string($expected) || !is_string($given) || !hash_equals($expected, $given)
            || !preg_match('~^https?://(?:[a-z0-9.-]+|\[::1\])(?::[0-9]{1,5})?$~D', $expected)) {
            return false;
        }
        $parts = parse_url($expected);
        if ($parts === false || !isset($parts['host']) || (isset($parts['port']) && $parts['port'] < 1)) {
            return false;
        }
        if ($parts['scheme'] === 'https') {
            return $request->isSecure();
        }
        if ($this->environment !== 'dev' || $request->isSecure()) {
            return false;
        }
        $host = $parts['host'];
        return in_array($host, ['localhost', '127.0.0.1', '[::1]'], true)
            || preg_match('/\.(?:localhost|local|test)$/D', $host) === 1
            || in_array($request->server->get('REMOTE_ADDR'), ['127.0.0.1', '::1'], true);
    }

    public function usesLocalHttpCookie(Request $request): bool
    {
        return $this->accepts($request) && !$request->isSecure();
    }
}
