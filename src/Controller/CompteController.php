<?php

namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Espace « Mon compte » : réservé aux utilisateurs connectés.
 * IsGranted sur la classe protège toutes les routes de ce contrôleur.
 */
#[IsGranted('ROLE_USER')]
final class CompteController extends AbstractController
{
    #[Route('/mon-compte', name: 'app_compte', methods: ['GET'])]
    public function index(): Response
    {
        // L'utilisateur connecté est disponible dans Twig via app.user :
        // pas besoin de le passer au template.
        return $this->render('compte/index.html.twig');
    }
}
