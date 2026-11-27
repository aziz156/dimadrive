<?php

namespace App\Controller;

use App\Entity\User;
use App\Form\RegistrationFormType;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Routing\Attribute\Route;

final class RegistrationController extends AbstractController
{
    #[Route('/inscription', name: 'app_register', methods: ['GET', 'POST'])]
    public function register(
        Request $request,
        UserPasswordHasherInterface $passwordHasher,
        EntityManagerInterface $entityManager,
    ): Response {
        // Un utilisateur déjà connecté n'a pas à créer un second compte.
        if ($this->getUser()) {
            return $this->redirectToRoute('app_home');
        }

        $user = new User();
        $form = $this->createForm(RegistrationFormType::class, $user);

        // Remplit $user avec les données envoyées (POST) et vérifie le jeton CSRF.
        $form->handleRequest($request);

        // isValid() lance toutes les contraintes : celles de User (20 ans, permis 2 ans,
        // email unique…) et celles du formulaire (mot de passe, conditions).
        if ($form->isSubmitted() && $form->isValid()) {
            /** @var string $plainPassword */
            $plainPassword = $form->get('plainPassword')->getData();

            // On ne stocke jamais le mot de passe : uniquement son hash.
            $user->setPassword($passwordHasher->hashPassword($user, $plainPassword));

            // Le rôle est fixé par le serveur, jamais par le formulaire.
            $user->setRoles(['ROLE_CLIENT']);

            // persist() prépare l'INSERT, flush() l'exécute (requête préparée par Doctrine).
            $entityManager->persist($user);
            $entityManager->flush();

            $this->addFlash('success', 'Votre compte a été créé. Vous pouvez maintenant vous connecter.');

            // Redirection après POST : un rafraîchissement de la page ne renverra pas le formulaire.
            return $this->redirectToRoute('app_login');
        }

        // Si le formulaire est envoyé mais invalide, render() répond avec le code 422
        // (nécessaire pour que Turbo affiche les erreurs).
        return $this->render('registration/register.html.twig', [
            'registrationForm' => $form,
        ]);
    }
}
