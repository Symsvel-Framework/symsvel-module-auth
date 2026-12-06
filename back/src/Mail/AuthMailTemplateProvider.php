<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Mail;

use SymSvel\Module\Mails\Mail\MailTemplate;
use SymSvel\Module\Mails\Mail\MailTemplateProviderInterface;
use SymSvel\Module\Mails\Mail\MailTemplateVariable;

/** Native password recovery messages for the two isolated Auth contexts. */
final readonly class AuthMailTemplateProvider implements MailTemplateProviderInterface
{
    public function templates(): iterable
    {
        foreach (['bo', 'app'] as $context) {
            $locales = [];
            foreach (['fr', 'en'] as $locale) {
                $prefix = sprintf('@Auth/mail/password-reset/%s/', $locale);
                $locales[$locale] = [
                    'subject' => $prefix.'subject.twig',
                    'html' => $prefix.'body.html.twig',
                    'text' => $prefix.'body.txt.twig',
                ];
            }
            yield new MailTemplate('auth.'.$context.'.password_reset', $locales, ['resetUrl'], [new MailTemplateVariable('resetUrl', 'bo.auth.mailVariables.resetUrl', ['html', 'text'], 'url')]);

            $verificationLocales = [];
            foreach (['fr', 'en'] as $locale) {
                $prefix = sprintf('@Auth/mail/email-verification/%s/', $locale);
                $verificationLocales[$locale] = [
                    'subject' => $prefix.'subject.twig',
                    'html' => $prefix.'body.html.twig',
                    'text' => $prefix.'body.txt.twig',
                ];
            }
            yield new MailTemplate('auth.'.$context.'.email_verification', $verificationLocales, ['verificationUrl'], [new MailTemplateVariable('verificationUrl', 'bo.auth.mailVariables.verificationUrl', ['html', 'text'], 'url')]);
        }

        $invitationLocales = [];
        foreach (['fr', 'en'] as $locale) {
            $prefix = sprintf('@Auth/mail/admin-invitation/%s/', $locale);
            $invitationLocales[$locale] = [
                'subject' => $prefix.'subject.twig',
                'html' => $prefix.'body.html.twig',
                'text' => $prefix.'body.txt.twig',
            ];
        }
        yield new MailTemplate('auth.bo.admin_invitation', $invitationLocales, ['invitationUrl'], [new MailTemplateVariable('invitationUrl', 'bo.auth.mailVariables.invitationUrl', ['html', 'text'], 'url')]);

        $appInvitationLocales = [];
        foreach (['fr', 'en'] as $locale) {
            $prefix = sprintf('@Auth/mail/app-invitation/%s/', $locale);
            $appInvitationLocales[$locale] = [
                'subject' => $prefix.'subject.twig',
                'html' => $prefix.'body.html.twig',
                'text' => $prefix.'body.txt.twig',
            ];
        }
        yield new MailTemplate('auth.app.user_invitation', $appInvitationLocales, ['invitationUrl'], [new MailTemplateVariable('invitationUrl', 'bo.auth.mailVariables.invitationUrl', ['html', 'text'], 'url')]);
    }
}
