<?php

namespace App\Controller\Admin;

use App\Repository\UserRepository;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Tableau de bord de l'administration : réservé à ROLE_ADMIN.
 * Le préfixe #[Route('/admin')] s'applique à toutes les routes de la classe.
 */
#[IsGranted('ROLE_ADMIN')]
#[Route('/admin')]
final class DashboardController extends AbstractController
{
    #[Route('', name: 'admin_dashboard', methods: ['GET'])]
    public function index(UserRepository $userRepository): Response
    {
        // Symfony injecte automatiquement le UserRepository (autowiring).
        // count([]) exécute un SELECT COUNT(*) préparé par Doctrine.
        return $this->render('admin/dashboard.html.twig', [
            'nbUtilisateurs' => $userRepository->count([]),
        ]);
    }
}
