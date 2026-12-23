import base64
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

KEY_LEN = 32          # AES-256
SALT_LEN = 16
NONCE_LEN = 12         # recomendado para GCM
PBKDF2_ITERS = 200_000


def derive_key(password: str, salt: bytes) -> bytes:
    return PBKDF2(password, salt, dkLen=KEY_LEN, count=PBKDF2_ITERS, hmac_hash_module=SHA256)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/encrypt", methods=["POST"])
def encrypt():
    data = request.get_json(force=True)
    plaintext = data.get("text", "")
    password = data.get("password", "")

    if not plaintext or not password:
        return jsonify({"error": "Falta el texto o la contraseña."}), 400

    salt = get_random_bytes(SALT_LEN)
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=get_random_bytes(NONCE_LEN))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))

    # Empaquetamos todo lo necesario para descifrar: salt + nonce + tag + ciphertext
    payload = salt + cipher.nonce + tag + ciphertext
    return jsonify({"payload": base64.b64encode(payload).decode("ascii")})


@app.route("/decrypt", methods=["POST"])
def decrypt():
    data = request.get_json(force=True)
    payload_b64 = data.get("payload", "")
    password = data.get("password", "")

    if not payload_b64 or not password:
        return jsonify({"error": "Falta el texto cifrado o la contraseña."}), 400

    try:
        raw = base64.b64decode(payload_b64)
        salt, nonce, tag, ciphertext = (
            raw[:SALT_LEN],
            raw[SALT_LEN:SALT_LEN + NONCE_LEN],
            raw[SALT_LEN + NONCE_LEN:SALT_LEN + NONCE_LEN + 16],
            raw[SALT_LEN + NONCE_LEN + 16:],
        )
        key = derive_key(password, salt)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        return jsonify({"text": plaintext.decode("utf-8")})
    except (ValueError, KeyError):
        # ValueError cubre: tag inválido (contraseña incorrecta o datos alterados)
        return jsonify({"error": "No se pudo descifrar. Contraseña incorrecta o datos corruptos."}), 400
    except Exception:
        return jsonify({"error": "Formato de texto cifrado inválido."}), 400


if __name__ == "__main__":
    app.run(debug=True)
