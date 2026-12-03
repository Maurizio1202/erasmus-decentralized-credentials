import base64
import datetime
import json
import os
import shutil
import hashlib
import time as mytime
import uuid
from cryptography.hazmat.primitives import serialization 
from cryptography import x509
from issuer_entity import revoke_credential, sign_credential
from accreditation_entity_ca import initialize_ca, sign_csr_with_ca
from did_manager import DIDManager
from issuer_entity import generate_issuer_key_and_csr
import issuer_entity
from smart_contracts import IdentitySmartContract
from verifier_entity import generate_verifier_key_and_csr
from blockchain import Blockchain, export_blockchain_to_json
from student import Student
from student_wallet import StudentWallet
from merkle_tree import MerkleTree, sha256
from verifier_entity import verify_merkle_proofs
from verifier_entity import check_issuance_date


def hash_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

def hash_json(obj):
    encoded = json.dumps(obj, sort_keys=True).encode()
    return hashlib.sha256(encoded).hexdigest()

def main():
    print("[System] Avvio del programma principale ")

    # --- Inizializzazione della directory Blockchain ---
    blockchain = Blockchain()
    identity_sc = IdentitySmartContract(blockchain)

    # --- Inizializzazione CA ---
    ca_cert_pem = initialize_ca()

    # --- Inizializzazione DIDManager ---
    if os.path.exists("dids"):
        shutil.rmtree("dids")
    did_manager = DIDManager(did_storage_path="dids")

    # --- CA: DID Document ---
    ca_name = "Academic Certificate Authority"
    ca_certificate = x509.load_pem_x509_certificate(ca_cert_pem)
    ca_public_key = ca_certificate.public_key()
    ca_public_key_pem = ca_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    ca_did = did_manager.generate_did(ca_name)
    ca_did_document = did_manager.create_did_document(ca_did, ca_public_key_pem, entity_type="AccreditationAuthority")
    did_manager.save_did_document(ca_did_document)
    identity_sc.register_did_document(ca_did_document)


    # --- ISSUER ---
    issuer_name = "Universita di Rennes"
    csr_issuer_path = generate_issuer_key_and_csr()
    cert_issuer_path = sign_csr_with_ca(csr_path=csr_issuer_path, entity_type="issuer")

    with open(cert_issuer_path, "rb") as f:
        issuer_cert = x509.load_pem_x509_certificate(f.read())

    issuer_public_key = issuer_cert.public_key()
    issuer_public_key_pem = issuer_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    issuer_did = did_manager.generate_did(issuer_name)
    

    # Inizializza revoked_credentials e Merkle tree per l'Issuer
    revoked_credentials = []
    revocation_tree = MerkleTree(revoked_credentials) 
    revocation_root = revocation_tree.get_root() 

    
    issuer_did_document = did_manager.create_did_document(
        issuer_did,
        issuer_public_key_pem,
        entity_type="Issuer", 
        revocation_root=revocation_root 
    )


    did_manager.save_did_document(issuer_did_document)
    identity_sc.register_did_document(issuer_did_document)

    # Assicurati che revocation_list.json sia creato, anche se inizialmente vuoto
    with open("issuer/revocation_list.json", "w") as f:
        json.dump(revoked_credentials, f)


    # --- VERIFIER ---
    verifier_name = "Universita di Salerno"
    csr_verifier_path, verifier_pubkey_path = generate_verifier_key_and_csr()
    cert_verifier_path = sign_csr_with_ca(csr_path=csr_verifier_path, entity_type="verifier")

    with open(verifier_pubkey_path, "rb") as f:
        verifier_public_key_pem = f.read()

    verifier_did = did_manager.generate_did(verifier_name)
    verifier_did_document = did_manager.create_did_document(verifier_did, verifier_public_key_pem, entity_type="Verifier")
    did_manager.save_did_document(verifier_did_document)
    identity_sc.register_did_document(verifier_did_document)

    export_blockchain_to_json(blockchain)
    print("\n[System] Blockchain salvata in 'blockchain.json'")
    print("\n[System] Inizializzazione completata\n")

    # --- Autenticazione Studente ---
    print("[Student] Fase di autenticazione...")
    student_id = input("[Issuer] Inserisci matricola studente: ")
    student = Student(student_id)

    if student.authenticate() == False:
        print("\n[Issuer] Autenticazione fallita. Accesso negato.")

    else:
        print("\n[Issuer] Autenticazione completata con successo!")

        # --- Generazione chiavi e wallet studente ---
        wallet = StudentWallet(student_id)
        wallet.generate_or_load_keys()
        student_pubkey_pem = wallet.export_public_key()

        student_did = did_manager.generate_did(student_id)
        student_did_document = did_manager.create_did_document(student_did, student_pubkey_pem, entity_type="Student")
        did_manager.save_did_document(student_did_document)

        identity_sc.register_did_document(student_did_document)
        export_blockchain_to_json(blockchain)
    
    

        # --- Recupera dati accademici e crea credenziale ---
        student_data = issuer_entity.get_student_academic_data(student.id_studente)

        start_time_emission = mytime.perf_counter()

        credential_dict = {
            "@context": [
                "https://www.w3.org/2018/credentials/v1",
                "https://www.european-credentials.eu/contexts/education/v1"
            ],
            "id": f"urn:uuid:{uuid.uuid4()}",
            "type": ["VerifiableCredential", "ErasmusMobilityCredential"],
            "issuer": issuer_did,
            "issuanceDate": datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z"),
            "credentialSubject": {
                "id": student_did,
                "id_studente": student.id_studente,
                "name": student_data["name"],
                "email": student_data.get("email", "N/D"),
                "homeUniversity": student_data.get("homeUniversity", {}),
                "hostUniversity": student_data.get("hostUniversity", {}),
                "mobilityPeriod": student_data.get("mobilityPeriod", {}),
                "mobilityType": student_data.get("mobilityType", ""),
                "exams": student_data.get("exams", []),
                "optionalExperience": student_data.get("optionalExperience", {})
            }
        }


        # Estrai attributi atomici della credenziale e prepara le foglie per l'albero Merkle della VC
        leaves_for_vc_merkle = [
            student.id_studente,
            student_data["name"]
        ] + [json.dumps(exam, sort_keys=True) for exam in student_data["exams"]] 



        # Costruzione Merkle Tree per la VC
        merkle_tree_vc_content = MerkleTree(leaves_for_vc_merkle)
        merkle_root_vc_content = merkle_tree_vc_content.get_root()

        # Salva separatamente la Merkle proof entry
        merkle_proof_entry = {
            "type": "MerkleProof2023",
            "merkleRoot": merkle_root_vc_content,
            "hashAlgorithm": "SHA-256"
        }

        # Firma la VC originale (senza alcuna proof ancora inserita)
        private_key_path = "issuer/issuer.key.pem"
        signed_credential = issuer_entity.sign_credential(credential_dict, private_key_path)

        # Estrai la firma RSA
        rsa_proof_entry = signed_credential["proof"]

        # Inserisci entrambi nel campo proof (ordine: Merkle, RSA)
        signed_credential["proof"] = [
            merkle_proof_entry,
            rsa_proof_entry
        ]

        end_time_emission = mytime.perf_counter()
        print("[Issuer] Tempo di emissione: {:.2f} secondi".format(end_time_emission - start_time_emission))

        # --- Invio credenziale firmata allo studente (simulato) ---
        wallet.save_credential(signed_credential)


        # --- Simulazione presentazione selettiva VC ---
        print("\n[Student] Quanti esami vuoi presentare al verifier?")
        n = int(input("[Student] Inserisci numero: "))

        # Carica la VC dal wallet
        loaded_vc = wallet.load_credential()

        
        # Estrai info originali per la ricostruzione dell'albero e le prove
        exams = loaded_vc["credentialSubject"]["exams"]
        student_id_from_vc = loaded_vc["credentialSubject"]["id_studente"] 
        student_name_from_vc = loaded_vc["credentialSubject"]["name"] 
        merkle_root_from_vc = loaded_vc["proof"][0]["merkleRoot"] 
        rsa_proof = loaded_vc["proof"][1]

        if n > len(exams):
            print(f"[Errore] Numero richiesto ({n}) maggiore del totale esami ({len(exams)}).")
            return

        selected_exams = exams[:n]

        # Ricostruzione Merkle Tree completo (con lo stesso formato usato in origine)
        leaves_for_vc_merkle_reconstruct = [
            student_id_from_vc, 
            student_name_from_vc 
        ] + [json.dumps(e, sort_keys=True) for e in exams]

        merkle_tree_reconstructed = MerkleTree(leaves_for_vc_merkle_reconstruct)
        
        reconstructed_merkle_root = merkle_tree_reconstructed.get_root() 
        if reconstructed_merkle_root != merkle_root_from_vc:
            print("[ERROR] Le radici Merkle della VC non corrispondono! Ricalcolo errato.")

        # Preparazione della credenziale selettiva
        selective_credential = {
            "@context": loaded_vc["@context"],
            "type": loaded_vc["type"],
            "issuer": loaded_vc["issuer"],
            "issuanceDate": loaded_vc["issuanceDate"],
            "credentialSubject": {
                "id": loaded_vc["credentialSubject"]["id"], 
                "id_studente": student_id_from_vc, 
                "name": student_name_from_vc, 
                "exams": selected_exams
            },
            "proof": []
        }

        # Aggiungi Merkle Proof per id_studente, name e ogni esame selezionato
        presented_leaves_original_form = [student_id_from_vc, student_name_from_vc] + [json.dumps(exam, sort_keys=True) for exam in selected_exams]

        for original_leaf_data in presented_leaves_original_form:
            hashed_leaf = sha256(original_leaf_data)
            proof = merkle_tree_reconstructed.get_proof_for_leaf(hashed_leaf)

 

            selective_credential["proof"].append({
                "type": "MerkleProof2023",
                "created": datetime.datetime.now(datetime.UTC).isoformat(),
                "proofValue": proof,
                "merkleRoot": merkle_root_from_vc, 
                "hashedLeaf": hashed_leaf 
            })


        # Aggiungi la firma RSA originale una sola volta
        selective_credential["proof"].append(rsa_proof)

        # Simula invio al Verifier
        print("\n[Student] Invio credenziale selettiva al verifier ...")
        with open("verifier/vp_to_verifier.json", "w") as f:
            json.dump(selective_credential, f, indent=4)
        print("[Student] Credenziale inviata: salvata in 'verifier/vp_to_verifier.json'")

        # === Lettura della VC selettiva ricevuta ===
        with open("verifier/vp_to_verifier.json", "r") as f:
            selective_vc = json.load(f)

        # Prepara i dati e le prove per verify_merkle_proofs
        verifier_data_to_check = [
            selective_vc["credentialSubject"]["id_studente"], 
            selective_vc["credentialSubject"]["name"] 
        ] + [json.dumps(exam, sort_keys=True) for exam in selective_vc["credentialSubject"]["exams"]]
        
        merkle_proofs_for_verification = [p for p in selective_vc["proof"] if p["type"] == "MerkleProof2023"]

        start_time_verification = mytime.perf_counter()

        if not verify_merkle_proofs(verifier_data_to_check, merkle_proofs_for_verification):
            print("[Verifier] Verifica Merkle della credenziale selettiva fallita. Processo interrotto")
            exit(1)

        if not check_issuance_date(loaded_vc):
            print("[Verifier] Credenziale rifiutata: data di emissione scaduta")
            return
        
        # --- Simulazione revoca della credenziale ---
        print("\n[Issuer] Simulazione revoca della credenziale...")

        # Calcolo del valore da inserire nella lista di revoca (sha256 della proofValue RSA)
        rsa_signature = rsa_proof["proofValue"]
        revocation_hash = hashlib.sha256(rsa_signature.encode('utf-8')).hexdigest()

        # Carica le credenziali revocate esistenti per aggiungere il nuovo hash
        try:
            with open("issuer/revocation_list.json", "r") as f:
                current_revoked_credentials = json.load(f)
        except FileNotFoundError:
            current_revoked_credentials = []

        if revocation_hash not in current_revoked_credentials:
            current_revoked_credentials.append(revocation_hash)

        # Ricostruisci Merkle Tree per la lista di revoca aggiornata
        revocation_tree = MerkleTree(current_revoked_credentials) 
        new_revocation_root = revocation_tree.get_root()

        # Aggiorna DID Document issuer con nuova radice revoca
        issuer_did_document["revocation"]["revocationListMerkleRoot"] = new_revocation_root
        did_manager.save_did_document(issuer_did_document)

        # Aggiorna blockchain con DID Document aggiornato
        identity_sc.register_did_document(issuer_did_document)
        export_blockchain_to_json(blockchain)

        # Salva revocation list aggiornata
        with open("issuer/revocation_list.json", "w") as f:
            json.dump(current_revoked_credentials, f, indent=4) 

        print("[Issuer] Credenziale revocata. Nuova radice revoca:", new_revocation_root)


        print("\n[Verifier] Verifica se la credenziale è revocata...")

        # Il Verifier carica la lista di revoca più recente dal file
        try:
            with open("issuer/revocation_list.json", "r") as f:
                verifier_revoked_credentials = json.load(f)
        except FileNotFoundError:
            verifier_revoked_credentials = []
        
        # Il Verifier crea un nuovo MerkleTree basato sulla lista caricata
        verifier_revocation_tree = MerkleTree(verifier_revoked_credentials)

        # Il Verifier risolve il DID dell'Issuer per ottenere la radice Merkle di revoca ancorata
        resolved_issuer_did_document = did_manager.resolve_did(issuer_did)
        anchored_merkle_root_from_did = resolved_issuer_did_document.get("revocation", {}).get("revocationListMerkleRoot")


        revocation_hash_to_check = sha256(rsa_signature)


        if revocation_hash_to_check in verifier_revoked_credentials:
            proof_revocation = verifier_revocation_tree.get_proof_for_leaf(revocation_hash_to_check)
            
            # Effettua la verifica Merkle direttamente
            is_revoked_verified = MerkleTree.verify_proof(revocation_hash_to_check, proof_revocation, anchored_merkle_root_from_did)
            
            if is_revoked_verified:
                print("[Verifier] Credenziale presentata risulta nella lista di revoca.")
                print("[Verifier] Verifica della credenziale fallita a causa della revoca.")
                end_time_verification = mytime.perf_counter()
                print("[Verifier] Tempo di verifica: {:.2f} secondi".format(end_time_verification - start_time_verification))
                return
                
            else:
                print("[Verifier] Errore: Credenziale risulta nella lista di revoca, ma verifica Merkle FALLITA.")
                
        else:
            print("[Verifier] Credenziale presentata NON risulta nella lista di revoca.")
            end_time_verification = mytime.perf_counter()
            print("[Verifier] Tempo di verifica: {:.2f} secondi".format(end_time_verification - start_time_verification))
            return
            

        print("[Verifier] Verifica della credenziale completata, tutto OK!")
        end_time_verification = mytime.perf_counter()

        print("[Verifier] Tempo di verifica: {:.2f} secondi".format(end_time_verification - start_time_verification))


if __name__ == "__main__":
    main()