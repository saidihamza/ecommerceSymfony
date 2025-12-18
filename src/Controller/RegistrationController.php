<?php

namespace App\Controller;

use App\Entity\User;
use App\Form\RegistrationFormType;
use App\Security\EmailVerifier;
use App\Security\SecurityAuthentificatorAuthenticator;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bridge\Twig\Mime\TemplatedEmail;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Mime\Address;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Contracts\Translation\TranslatorInterface;
use Symfony\Component\Uid\Uuid;

class RegistrationController extends AbstractController
{
    public function __construct(private EmailVerifier $emailVerifier)
    {
    }

    #[Route('/register', name: 'app_register')]
    public function register(Request $request, UserPasswordHasherInterface $userPasswordHasher, Security $security, EntityManagerInterface $entityManager): Response
    {
        $user = new User();
        $form = $this->createForm(RegistrationFormType::class, $user);
        $form->handleRequest($request);

        if ($form->isSubmitted() && $form->isValid()) {
            /** @var string $plainPassword */
            $plainPassword = $form->get('plainPassword')->getData();

            // encode the plain password
            $user->setPassword($userPasswordHasher->hashPassword($user, $plainPassword));

            // Générer un token unique pour la vérification email
            $user->setVerificationToken(Uuid::v4()->toRfc4122());

            $entityManager->persist($user);
            $entityManager->flush();

            // Générer l'URL de confirmation avec le token stocké
            $verifyUrl = $this->generateUrl('app_verify_email', [
                'id' => $user->getId(),
                'token' => $user->getVerificationToken()
            ], 0); // 0 = URL absolue relative au site

            // Envoyer l'email avec le lien de confirmation
            $this->emailVerifier->sendEmailConfirmation('app_verify_email', $user,
                (new TemplatedEmail())
                    ->from(new Address('Hamza@digilinks.io', 'HamzaSaidi'))
                    ->to((string) $user->getEmail())
                    ->subject('Please Confirm your Email')
                    ->htmlTemplate('registration/confirmation_email.html.twig')
                    ->context([
                        'verifyUrl' => $verifyUrl
                    ])
            );

            return $security->login($user, SecurityAuthentificatorAuthenticator::class, 'main');
        }

        return $this->render('registration/register.html.twig', [
            'registrationForm' => $form,
        ]);
    }

    #[Route('/verify/email', name: 'app_verify_email')]
    public function verifyUserEmail(Request $request, EntityManagerInterface $entityManager, TranslatorInterface $translator): Response
    {
        $userId = $request->query->get('id');
        $token = $request->query->get('token');

        $user = $entityManager->getRepository(User::class)->find($userId);

        if (!$user || $user->getVerificationToken() !== $token) {
            $this->addFlash('verify_email_error', 'Lien de vérification invalide ou expiré.');
            return $this->redirectToRoute('app_register');
        }

        // Activer le compte et supprimer le token
        $user->setVerificationToken('');
        $entityManager->flush();

        $this->addFlash('success', 'Votre email a été vérifié avec succès.');

        return $this->redirectToRoute('app_home');
    }
}
