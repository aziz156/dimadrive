<?php

namespace App\Command;

use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Validator\Constraints\Length;
use Symfony\Component\Validator\Constraints\NotBlank;
use Symfony\Component\Validator\Constraints\PasswordStrength;
use Symfony\Component\Validator\Validator\ValidatorInterface;

/**
 * Crée un administrateur depuis le terminal : php bin/console app:create-admin
 *
 * Pourquoi une commande et pas un formulaire ? Aucune page web ne permet de devenir admin :
 * il faut un accès au serveur. Un attaquant ne peut donc pas créer de compte admin depuis Internet.
 */
#[AsCommand(name: 'app:create-admin', description: 'Crée un compte administrateur (ROLE_ADMIN).')]
final class CreateAdminCommand extends Command
{
    // Injection de dépendances : Symfony fournit automatiquement ces services (autowiring).
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly UserPasswordHasherInterface $passwordHasher,
        private readonly ValidatorInterface $validator,
    ) {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $io->title('Création d\'un administrateur DimaDrive');

        $user = new User();
        $user->setEmail($io->ask('Adresse email'));
        $user->setPrenom($io->ask('Prénom'));
        $user->setNom($io->ask('Nom'));
        $user->setTelephone($io->ask('Téléphone'));
        $user->setDateNaissance($this->askDate($io, 'Date de naissance (AAAA-MM-JJ)'));
        $user->setDatePermis($this->askDate($io, 'Date d\'obtention du permis (AAAA-MM-JJ)'));

        // askHidden : rien ne s'affiche pendant la saisie (le mot de passe n'apparaît pas à l'écran).
        $plainPassword = (string) $io->askHidden('Mot de passe (12 caractères minimum, invisible pendant la saisie)');
        $confirmation = (string) $io->askHidden('Confirmer le mot de passe');

        if ($plainPassword !== $confirmation) {
            $io->error('Les deux mots de passe ne correspondent pas.');

            return Command::FAILURE;
        }

        // Mêmes règles que sur le site : contraintes de l'entité User + règles du mot de passe.
        $violations = $this->validator->validate($user);
        $violations->addAll($this->validator->validate($plainPassword, [
            new NotBlank(message: 'Le mot de passe est obligatoire.'),
            new Length(min: 12, max: 4096, minMessage: 'Le mot de passe doit contenir au moins {{ limit }} caractères.'),
            new PasswordStrength(message: 'Ce mot de passe est trop faible.'),
        ]));

        if (count($violations) > 0) {
            foreach ($violations as $violation) {
                $champ = $violation->getPropertyPath() ?: 'motDePasse';
                $io->error($champ.' : '.$violation->getMessage());
            }

            return Command::FAILURE;
        }

        $user->setPassword($this->passwordHasher->hashPassword($user, $plainPassword));
        $user->setRoles(['ROLE_ADMIN']);

        $this->entityManager->persist($user);
        $this->entityManager->flush();

        $io->success(sprintf('Administrateur %s créé.', $user->getEmail()));

        return Command::SUCCESS;
    }

    /**
     * Pose la question jusqu'à obtenir une date valide au format AAAA-MM-JJ.
     */
    private function askDate(SymfonyStyle $io, string $question): \DateTimeImmutable
    {
        return $io->ask($question, null, function (?string $valeur): \DateTimeImmutable {
            // « ! » remet l'heure à 00:00:00 ; on vérifie aussi que la date existe (pas de 2001-02-30).
            $date = \DateTimeImmutable::createFromFormat('!Y-m-d', (string) $valeur);

            if ($date === false || $date->format('Y-m-d') !== $valeur) {
                throw new \RuntimeException('Format attendu : AAAA-MM-JJ, par exemple 1998-05-14.');
            }

            return $date;
        });
    }
}
