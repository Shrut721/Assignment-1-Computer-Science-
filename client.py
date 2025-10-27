"""
E2EE Chat Client

Features:
- On first run for a username, generates RSA key pair and saves:
  <username>_private.pem, <username>_public.pem
- Registers public key with the server upon connection.
- Commands:
    start_session <target>   -> request target pubkey, create AES-256 key, encrypt with target pubkey and send
    send <target> <message>  -> AES-GCM encrypt message with session key and send
    exit                     -> quit

Client keeps <username>_messages.json logging ciphertext and plaintext.
"""

import os
import sys
import json
import time
import base64
import socket
import secrets
import threading
from datetime import datetime
from typing import Dict

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# === Constants ===
HOST = '127.0.0.1'
PORT = 9000
BUFFER = 65536


# === File Handling ===
def save_messages(username: str, entry: dict):
    """Append a chat entry to <username>_messages.json"""
    filename = f"{username}_messages.json"
    try:
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                logs = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            logs = []

        logs.append(entry)
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(logs, f, indent=2)
    except Exception as e:
        print('[client] Failed to write messages file:', e)


# === RSA Key Management ===
def generate_rsa(username: str):
    """Generate RSA private/public key pair and save to files."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open(f"{username}_private.pem", 'wb') as f:
        f.write(private_pem)
    with open(f"{username}_public.pem", 'wb') as f:
        f.write(public_pem)

    return private_key, public_key


def load_keys(username: str):
    """Load existing RSA keys or generate new ones if missing."""
    try:
        with open(f"{username}_private.pem", 'rb') as f:
            priv = serialization.load_pem_private_key(f.read(), password=None)
        with open(f"{username}_public.pem", 'rb') as f:
            pub = serialization.load_pem_public_key(f.read())
    except FileNotFoundError:
        priv, pub = generate_rsa(username)
    return priv, pub


# === Network Communication ===
def send_json(sock: socket.socket, obj: dict):
    """Send a JSON object over socket."""
    data = (json.dumps(obj, separators=(",", ":")) + "\n").encode('utf-8')
    sock.sendall(data)


# === Encryption / Decryption ===
def aes_encrypt_b64(aes_key: bytes, plaintext: str) -> str:
    """Encrypt plaintext using AES-GCM and return base64 string."""
    aesgcm = AESGCM(aes_key)
    nonce = secrets.token_bytes(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
    return base64.b64encode(nonce + ciphertext).decode('utf-8')


def aes_decrypt_b64(aes_key: bytes, payload_b64: str):
    """Decrypt AES-GCM base64 payload."""
    try:
        raw = base64.b64decode(payload_b64)
        nonce, ciphertext = raw[:12], raw[12:]
        aesgcm = AESGCM(aes_key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode('utf-8')
    except Exception:
        return None


def rsa_encrypt_pub_pem(pub_pem_str: str, data: bytes) -> str:
    """Encrypt data with RSA public key PEM, return base64."""
    pub = serialization.load_pem_public_key(pub_pem_str.encode('utf-8'))
    encrypted = pub.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(encrypted).decode('utf-8')


def rsa_decrypt_priv(priv, b64data: str) -> bytes:
    """Decrypt RSA base64 ciphertext using private key."""
    encrypted = base64.b64decode(b64data)
    return priv.decrypt(
        encrypted,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


# === Listener Thread ===
def listen_loop(sock: socket.socket, username: str, priv, session_keys: Dict[str, bytes]):
    """Listen for incoming messages from the server."""
    buffer = b""
    try:
        while True:
            chunk = sock.recv(BUFFER)
            if not chunk:
                print('[client] Server closed connection')
                break

            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                if not line:
                    continue

                try:
                    msg = json.loads(line.decode('utf-8'))
                except Exception as e:
                    print('[client] Invalid JSON:', e)
                    continue

                mtype = msg.get('type')

                if mtype == 'pub_response':
                    target = msg.get('target')
                    pub = msg.get('public_key')
                    if pub:
                        with open(f"{target}_public_from_server.pem", 'wb') as f:
                            f.write(pub.encode('utf-8'))

                elif mtype == 'session_key':
                    frm = msg.get('from')
                    payload = msg.get('payload')
                    print(f"\n[CIPHERTEXT - session_key] from {frm}: {payload}")

                    try:
                        dec = rsa_decrypt_priv(priv, payload)
                        session_keys[frm] = dec
                        print(f"[DECRYPTED - session_key] from {frm}: (stored session key len={len(dec)})")

                        entry = {
                            "timestamp": datetime.utcnow().isoformat() + "Z",
                            "type": "session_key_received",
                            "from": frm,
                            "to": username,
                            "ciphertext": payload,
                            "plaintext": "<session key stored>"
                        }
                        save_messages(username, entry)

                    except Exception as e:
                        print('[client] Failed to decrypt session key:', e)

                elif mtype == 'message':
                    frm = msg.get('from')
                    payload = msg.get('payload')
                    print(f"\n[CIPHERTEXT] from {frm}: {payload}")

                    sk = session_keys.get(frm)
                    plaintext = aes_decrypt_b64(sk, payload) if sk else None

                    if plaintext:
                        print(f"[PLAINTEXT] from {frm}: {plaintext}")
                    else:
                        print('[client] AES decrypt failed or no session key for', frm)

                    entry = {
                        "timestamp": datetime.utcnow().isoformat() + "Z",
                        "type": "message_received",
                        "from": frm,
                        "to": username,
                        "ciphertext": payload,
                        "plaintext": plaintext
                    }
                    save_messages(username, entry)

                elif mtype == 'registered':
                    pass  # Acknowledgment only

                else:
                    print('[client] Unknown message type:', mtype)
    except Exception as e:
        print('[client] Listen loop error:', e)


# === Main Entry Point ===
def main():
    if len(sys.argv) < 2:
        print('Usage: python client.py <username>')
        return

    username = sys.argv[1]
    priv, pub = load_keys(username)

    pub_pem_str = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')

    # Connect to server
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))

    # Register public key
    send_json(sock, {'type': 'register', 'username': username, 'public_key': pub_pem_str})
    print(f"[client:{username}] Connected and registered with server")

    session_keys: Dict[str, bytes] = {}

    threading.Thread(target=listen_loop, args=(sock, username, priv, session_keys), daemon=True).start()

    try:
        while True:
            line = input('> ').strip()
            if not line:
                continue

            parts = line.split(' ', 2)
            cmd = parts[0].lower()

            if cmd == 'exit':
                break

            elif cmd == 'start_session' and len(parts) >= 2:
                target = parts[1]
                send_json(sock, {'type': 'request_pub', 'username': username, 'target': target})

                time.sleep(0.2)
                fname = f"{target}_public_from_server.pem"
                if not os.path.exists(fname):
                    print('[client] No public key available for', target)
                    continue

                with open(fname, 'rb') as f:
                    target_pub = f.read().decode('utf-8')

                aes_key = secrets.token_bytes(32)
                enc_key = rsa_encrypt_pub_pem(target_pub, aes_key)

                send_json(sock, {'type': 'session_key', 'from': username, 'to': target, 'payload': enc_key})
                session_keys[target] = aes_key

                print(f"[client] Session key generated and sent to {target}")
                save_messages(username, {
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "type": "session_key_sent",
                    "from": username,
                    "to": target,
                    "ciphertext": enc_key,
                    "plaintext": "<session key sent>"
                })

            elif cmd == 'send' and len(parts) >= 3:
                target, message = parts[1], parts[2]
                sk = session_keys.get(target)

                if not sk:
                    print('[client] No session key for', target, '— run start_session first')
                    continue

                payload = aes_encrypt_b64(sk, message)
                send_json(sock, {'type': 'message', 'from': username, 'to': target, 'payload': payload})
                print('[client] Encrypted message sent')

                save_messages(username, {
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "type": "message_sent",
                    "from": username,
                    "to": target,
                    "ciphertext": payload,
                    "plaintext": message
                })

            else:
                print('Commands: start_session <target>, send <target> <message>, exit')

    finally:
        try:
            sock.close()
        except Exception:
            pass


if __name__ == '__main__':
    main()