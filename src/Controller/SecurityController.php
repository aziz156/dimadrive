<?php

namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Authentication\AuthenticationUtils;

final class SecurityController extends AbstractController
{
    /**
     * Affiche le formulaire de connexion (GET).
     * Le POST est intercepté par le pare-feu (form_login dans security.yaml) AVANT
     * d'arriver ici : c'est Symfony qui vérifie l'email, le mot de passe et le jeton CSRF.
     */
    #[Route('/connexion', name: 'app_login', methods: ['GET', 'POST'])]
    public function login(AuthenticationUtils $authenticationUtils): Response
    {
        // Déjà connecté : inutile de revoir le formulaire.
        if ($this->getUser()) {
            return $this->redirectToRoute('app_home');
        }

        return $this->render('security/login.html.twig', [
            // Dernière erreur de connexion (mauvais identifiants, jeton CSRF invalide…)
            'error' => $authenticationUtils->getLastAuthenticationError(),
            // Dernier email saisi, pour ne pas obliger l'utilisateur à le retaper
            'last_username' => $authenticationUtils->getLastUsername(),
        ]);
    }

    /**
     * Cette méthode n'est jamais exécutée : le pare-feu intercepte /deconnexion
     * (clé logout dans security.yaml), vérifie le jeton CSRF et détruit la session.
     */
    #[Route('/deconnexion', name: 'app_logout', methods: ['GET'])]
    public function logout(): void
    {
        throw new \LogicException('Cette méthode est interceptée par la clé logout du pare-feu.');
    }
}
