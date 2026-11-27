<?php

namespace App\Form;

use App\Entity\User;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\CheckboxType;
use Symfony\Component\Form\Extension\Core\Type\DateType;
use Symfony\Component\Form\Extension\Core\Type\EmailType;
use Symfony\Component\Form\Extension\Core\Type\PasswordType;
use Symfony\Component\Form\Extension\Core\Type\RepeatedType;
use Symfony\Component\Form\Extension\Core\Type\TelType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\OptionsResolver\OptionsResolver;
use Symfony\Component\Validator\Constraints\IsTrue;
use Symfony\Component\Validator\Constraints\Length;
use Symfony\Component\Validator\Constraints\NotBlank;
use Symfony\Component\Validator\Constraints\NotCompromisedPassword;
use Symfony\Component\Validator\Constraints\PasswordStrength;

/**
 * Formulaire d'inscription d'un client.
 * Les règles sur nom, email, dates (20 ans, permis 2 ans)… sont dans l'entité User.
 * Ici on ajoute seulement les champs qui ne sont PAS stockés tels quels (mapped: false).
 */
class RegistrationFormType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder
            ->add('prenom', TextType::class, [
                'label' => 'Prénom',
                'attr' => ['autocomplete' => 'given-name'],
            ])
            ->add('nom', TextType::class, [
                'label' => 'Nom',
                'attr' => ['autocomplete' => 'family-name'],
            ])
            ->add('email', EmailType::class, [
                'label' => 'Adresse email',
                'attr' => ['autocomplete' => 'email'],
            ])
            ->add('telephone', TelType::class, [
                'label' => 'Téléphone',
                'attr' => ['autocomplete' => 'tel', 'placeholder' => '+216 ou 8 chiffres'],
            ])
            ->add('dateNaissance', DateType::class, [
                'label' => 'Date de naissance',
                'widget' => 'single_text',         // un seul champ <input type="date">
                'input' => 'datetime_immutable',   // donne un DateTimeImmutable à l'entité
            ])
            ->add('datePermis', DateType::class, [
                'label' => 'Date d\'obtention du permis',
                'widget' => 'single_text',
                'input' => 'datetime_immutable',
            ])
            // Mot de passe en clair : jamais enregistré (mapped: false).
            // Le contrôleur le hache puis met le hash dans User::password.
            ->add('plainPassword', RepeatedType::class, [
                'type' => PasswordType::class,
                'mapped' => false,
                'invalid_message' => 'Les deux mots de passe ne correspondent pas.',
                'first_options' => [
                    'label' => 'Mot de passe (12 caractères minimum)',
                    'attr' => ['autocomplete' => 'new-password'],
                ],
                'second_options' => [
                    'label' => 'Confirmer le mot de passe',
                    'attr' => ['autocomplete' => 'new-password'],
                ],
                'constraints' => [
                    new NotBlank(message: 'Le mot de passe est obligatoire.'),
                    // max 4096 : évite qu'un mot de passe géant surcharge le serveur au hachage
                    new Length(
                        min: 12,
                        max: 4096,
                        minMessage: 'Le mot de passe doit contenir au moins {{ limit }} caractères.',
                    ),
                    new PasswordStrength(
                        message: 'Ce mot de passe est trop faible : mélangez majuscules, minuscules, chiffres et symboles.',
                    ),
                    // Vérifie (de façon anonyme) que le mot de passe n'apparaît pas dans une fuite connue.
                    // skipOnError : si le service est injoignable (pas d'internet), on ne bloque pas l'inscription.
                    new NotCompromisedPassword(
                        message: 'Ce mot de passe est apparu dans une fuite de données : choisissez-en un autre.',
                        skipOnError: true,
                    ),
                ],
            ])
            ->add('agreeTerms', CheckboxType::class, [
                'label' => 'J\'accepte les conditions de location',
                'mapped' => false,
                'constraints' => [
                    new IsTrue(message: 'Vous devez accepter les conditions de location.'),
                ],
            ])
        ;
        // Pas de champ « roles » : un visiteur ne peut pas se donner ROLE_ADMIN
        // en ajoutant un champ dans la requête (Symfony refuse les champs inconnus).
    }

    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults([
            'data_class' => User::class,
            // La protection CSRF des formulaires est activée par défaut ;
            // on donne un identifiant de jeton propre à ce formulaire.
            'csrf_token_id' => 'registration',
        ]);
    }
}
