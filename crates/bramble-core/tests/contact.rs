use bramble_api::contact::{derive_master_key, prove_ownership, verify_ownership, PROOF_LENGTH};
use bramble_crypto::AgreementKeyPair;

#[test]
fn both_parties_derive_the_same_contact_master_key() {
    let alice_static = AgreementKeyPair::generate().unwrap();
    let alice_ephemeral = AgreementKeyPair::generate().unwrap();
    let bob_static = AgreementKeyPair::generate().unwrap();
    let bob_ephemeral = AgreementKeyPair::generate().unwrap();

    let alice_master = derive_master_key(
        bob_static.public_key(),
        bob_ephemeral.public_key(),
        &alice_static,
        &alice_ephemeral,
        true,
    )
    .unwrap();
    let bob_master = derive_master_key(
        alice_static.public_key(),
        alice_ephemeral.public_key(),
        &bob_static,
        &bob_ephemeral,
        false,
    )
    .unwrap();
    assert_eq!(alice_master.as_bytes(), bob_master.as_bytes());
}

#[test]
fn contact_ownership_proofs_round_trip() {
    let alice_static = AgreementKeyPair::generate().unwrap();
    let alice_ephemeral = AgreementKeyPair::generate().unwrap();
    let bob_static = AgreementKeyPair::generate().unwrap();
    let bob_ephemeral = AgreementKeyPair::generate().unwrap();
    let alice_master = derive_master_key(
        bob_static.public_key(),
        bob_ephemeral.public_key(),
        &alice_static,
        &alice_ephemeral,
        true,
    )
    .unwrap();
    let bob_master = derive_master_key(
        alice_static.public_key(),
        alice_ephemeral.public_key(),
        &bob_static,
        &bob_ephemeral,
        false,
    )
    .unwrap();

    let alice_proof = prove_ownership(&alice_master, true).unwrap();
    let bob_proof = prove_ownership(&bob_master, false).unwrap();
    assert_eq!(alice_proof.len(), PROOF_LENGTH);
    assert!(verify_ownership(&alice_proof, &bob_master, true).unwrap());
    assert!(verify_ownership(&bob_proof, &alice_master, false).unwrap());
    assert!(!verify_ownership(&alice_proof, &bob_master, false).unwrap());
    assert!(!verify_ownership(&bob_proof, &alice_master, true).unwrap());
}

#[test]
fn role_swap_does_not_derive_the_same_master_key() {
    let alice_static = AgreementKeyPair::generate().unwrap();
    let alice_ephemeral = AgreementKeyPair::generate().unwrap();
    let bob_static = AgreementKeyPair::generate().unwrap();
    let bob_ephemeral = AgreementKeyPair::generate().unwrap();
    let alice_master = derive_master_key(
        bob_static.public_key(),
        bob_ephemeral.public_key(),
        &alice_static,
        &alice_ephemeral,
        true,
    )
    .unwrap();
    let wrong_role = derive_master_key(
        bob_static.public_key(),
        bob_ephemeral.public_key(),
        &alice_static,
        &alice_ephemeral,
        false,
    )
    .unwrap();
    assert_ne!(alice_master.as_bytes(), wrong_role.as_bytes());
}
