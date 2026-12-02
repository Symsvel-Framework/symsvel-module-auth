<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SymSvel\Module\Auth\Mail\AuthMailTemplateProvider;

final class AuthMailTemplateProviderTest extends TestCase
{
    public function testProvidesLocalizedRecoveryAndVerificationTemplatesForBothContexts(): void
    {
        $templates = iterator_to_array((new AuthMailTemplateProvider())->templates());
        self::assertCount(6, $templates);

        $expected = [
            'auth.bo.password_reset' => ['resetUrl', 'password-reset'],
            'auth.bo.email_verification' => ['verificationUrl', 'email-verification'],
            'auth.app.password_reset' => ['resetUrl', 'password-reset'],
            'auth.app.email_verification' => ['verificationUrl', 'email-verification'],
            'auth.bo.admin_invitation' => ['invitationUrl', 'admin-invitation'],
            'auth.app.user_invitation' => ['invitationUrl', 'app-invitation'],
        ];

        foreach ($templates as $template) {
            self::assertArrayHasKey($template->id, $expected);
            [$variable, $directory] = $expected[$template->id];
            self::assertSame([$variable], $template->variables);
            self::assertTrue($template->isCustomizable());
            self::assertSame('none', $template->appCustomization);
            self::assertCount(1, $template->customizationVariables);
            $metadata = $template->customizationVariables[0];
            self::assertSame($variable, $metadata->name);
            self::assertSame('bo.auth.mailVariables.'.$variable, $metadata->descriptionKey);
            self::assertSame(['html', 'text'], $metadata->requiredIn);
            self::assertSame('url', $metadata->kind);
            foreach (['fr', 'en'] as $locale) {
                $dictionarySource = trim(file_get_contents(dirname(__DIR__, 3).'/bo/src/lib/translations/'.$locale.'.ts'));
                $dictionary = json_decode(substr($dictionarySource, strlen('export default '), -strlen(' as const;')), true, 32, JSON_THROW_ON_ERROR);
                [, $context, $name] = explode('.', $template->id);
                self::assertNotEmpty($dictionary['mailTemplates'][$context][$name]);
                self::assertNotEmpty($dictionary['mailVariables'][$variable]);
                $parts = [];
                foreach ($template->locales[$locale] as $part => $twigPath) {
                    self::assertStringStartsWith('@Auth/mail/'.$directory.'/'.$locale.'/', $twigPath);
                    $relative = substr($twigPath, strlen('@Auth/'));
                    self::assertFileExists(__DIR__.'/../../templates/'.$relative);
                    $parts[$part] = trim(file_get_contents(__DIR__.'/../../templates/'.$relative));
                }
                $renderer = new \SymSvel\Module\Mails\Mail\MailCustomizationRenderer();
                $renderer->validate($template, new \SymSvel\Module\Mails\Mail\MailCustomization(...$parts));
                // Both body formats must retain the actual action, not merely an
                // occurrence of its name or a non-functional HTML link.
                foreach (['html', 'text'] as $required) {
                    $invalid = $parts;
                    $invalid[$required] = $required === 'html' ? '<p>Missing action</p>' : 'Missing action';
                    try {
                        $renderer->validate($template, new \SymSvel\Module\Mails\Mail\MailCustomization(...$invalid));
                        self::fail('Required action link was removed.');
                    } catch (\SymSvel\Module\Mails\Mail\MailCustomizationViolation $e) {
                        self::assertSame('missing_required_variable', $e->reason);
                        self::assertSame($required, $e->part);
                        self::assertSame($variable, $e->variable);
                    }
                }
            }
            unset($expected[$template->id]);
        }
        self::assertSame([], $expected);
    }
}
