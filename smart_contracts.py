from blockchain import Blockchain
import json
import hashlib

class IdentitySmartContract:
    def __init__(self, blockchain: Blockchain):
        self.blockchain = blockchain

    def register_certificate(self, did: str, certificate_path: str):
        cert_hash = self._hash_file(certificate_path)
        self.blockchain.add_block("certificato", did, cert_hash)
        print(f"[SmartContract] Certificato registrato per DID: {did}")
        return cert_hash


    def register_did_document(self, did_document: dict):
        did = did_document["id"]
        doc_hash = self._hash_json(did_document)
        self.blockchain.add_block("did document", did, doc_hash)
        print(f"[SmartContract] DID Document registrato per DID: {did}")
        return doc_hash
    

    def update_did_document(self, updated_doc: dict):
        did = updated_doc["id"]
        doc_hash = self._hash_json(updated_doc)
        self.blockchain.add_block("did document", did, doc_hash)
        print(f"[SmartContract] DID Document aggiornato per DID: {did}")
        return doc_hash

   

    def _hash_file(self, path):
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def _hash_json(self, obj):
        encoded = json.dumps(obj, sort_keys=True).encode()
        return hashlib.sha256(encoded).hexdigest()


class CredentialSmartContract:
    def __init__(self, blockchain: Blockchain):
        self.blockchain = blockchain

    def publish_credential_hash(self, did: str, credential: dict):
        credential_hash = self._hash_json(credential)
        self.blockchain.add_block("verifiable credential", did, credential_hash)
        print(f"[SmartContract] Credenziale pubblicata per DID: {did}")
        return credential_hash

    def verify_credential(self, did: str, credential: dict):
        credential_hash = self._hash_json(credential)
        registered = self.blockchain.is_hash_registered("verifiable credential", did, credential_hash)
        print(f"[SmartContract] Verifica credenziale per DID {did}: {'VALIDA' if registered else 'NON VALIDA'}")
        return registered

    def _hash_json(self, obj):
        encoded = json.dumps(obj, sort_keys=True).encode()
        return hashlib.sha256(encoded).hexdigest()