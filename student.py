import random
import time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os
import json
import base64
import hashlib

class Student:
    valid_students = {
        "STUDENT104": {"password": "prova2025", "email": "student104@example.org"}
    }

    OTP_VALIDITY_SECONDS = 120       # OTP valido per 2 minuti
    OTP_INITIAL_INTERVAL = 30        # intervallo iniziale 30 secondi
    OTP_MAX_INTERVAL = 480           # massimo intervallo 8 minuti

    def __init__(self, id_studente):
        self.id_studente = id_studente
        self.email = None
        self.authenticated = False
        self.last_otp_time = 0
        self.current_otp = None
        self.otp_wait_interval = self.OTP_INITIAL_INTERVAL


    def generate_keypair_and_get_public_key(self):
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = self.private_key.public_key()
        pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem

    def receive_signed_credential(self, signed_credential):
        self.signed_credential = signed_credential
        print("[Student] Credential firmata ricevuta.")

    def encrypt_and_store_credential(self):
        # Chiedi password per cifrare la credenziale nel wallet
        pwd = input("[Student] Inserisci password per proteggere la credential nel wallet: ").encode('utf-8')
        # Deriva una key simmetrica da pwd (per semplicità, usa direttamente l'hash sha256 della pwd)
        key = hashlib.sha256(pwd).digest()
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
        encryptor = cipher.encryptor()

        credential_json = json.dumps(self.signed_credential).encode('utf-8')
        encrypted_credential = encryptor.update(credential_json) + encryptor.finalize()

        # Salvo su file simulato wallet
        with open(f"{self.matricola}_wallet.enc", "wb") as f:
            f.write(iv + encrypted_credential)
        print("[Student] Credential cifrata e salvata nel wallet digitale.")

    def authenticate_password(self, password):
        record = self.valid_students.get(self.id_studente)
        if record and record["password"] == password:
            self.email = record["email"]
            print("[Issuer] Password corretta.")
            return True
        print("[Issuer] ID studente o password errati.")
        return False

    def generate_otp(self):
        now = time.time()
        elapsed = now - self.last_otp_time
        if elapsed < self.otp_wait_interval:
            wait = int(self.otp_wait_interval - elapsed)
            print(f"[Issuer] Devi attendere {wait} secondi prima di richiedere un nuovo OTP.")
            # Raddoppia il wait interval per la prossima volta, ma non oltre il massimo
            self.otp_wait_interval = min(self.otp_wait_interval * 2, self.OTP_MAX_INTERVAL)
            return None

        # Resetta intervallo a quello iniziale se la richiesta è ok
        self.otp_wait_interval = self.OTP_INITIAL_INTERVAL
        self.current_otp = str(random.randint(100000, 999999))
        self.last_otp_time = now
        return self.current_otp

    def authenticate_otp(self):
        otp = self.generate_otp()
        if otp is None:
            return False
        print(f"[Issuer] OTP inviato a {self.email}: {otp}")

        start_time = time.time()
        entered = input("[Issuer] Inserisci OTP ricevuto: ")
        elapsed = time.time() - start_time

        if elapsed > self.OTP_VALIDITY_SECONDS:
            print("[Issuer] OTP scaduto.")
            return False
        if entered == otp:
            print("[Issuer] OTP verificato.")
            self.authenticated = True
            return True
        print("[Issuer] OTP non valido.")
        return False

    def authenticate(self):
        print("\n=== Autenticazione Studente ===")
        password = input("Password: ")
        if self.authenticate_password(password):
            return self.authenticate_otp()
        return False
