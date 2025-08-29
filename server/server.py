from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
import bcrypt
import shelve
import base64
from cryptography import x509
from cryptography.x509.oid import NameOID

app = Flask(__name__)

DB_FILE = 'users.db'

def generate_csr(private_key, username, email="user@example.com"):
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, username),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email)
    ])).sign(private_key, hashes.SHA256(), default_backend())
    return csr.public_bytes(serialization.Encoding.PEM)


from flask import send_from_directory
from flask_swagger_ui import get_swaggerui_blueprint

SWAGGER_URL = '/docs'
API_URL = '/openapi.yaml'  # served statically

swaggerui_blueprint = get_swaggerui_blueprint(
    SWAGGER_URL,  # Swagger UI endpoint
    API_URL,      # OpenAPI file
    config={'app_name': "DSS API"}
)
app.register_blueprint(swaggerui_blueprint, url_prefix=SWAGGER_URL)

@app.route('/openapi.yaml')
def openapi_yaml():
    return send_from_directory('.', 'openapi.yaml')  # serve the YAML file

@app.route('/ui', methods=['GET'])
def ui():
    return send_from_directory('frontend', 'index.html')



@app.route('/')
def hello():
    return "Hello, this is the Digital Signature Server!"

import secrets, string, unicodedata, re
from datetime import datetime, timezone

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json(silent=True)
    if data is None:
        return jsonify({'error': 'JSON body required.'}), 400

    # Accept both raw list and {"employees": [...]}
    employees = data if isinstance(data, list) else data.get('employees')
    if not employees or not isinstance(employees, list):
        return jsonify({'error': 'Provide a list of employees.'}), 400

    def norm_ascii(s: str) -> str:
        # strip accents, lowercase, remove non-letters/digits
        s = unicodedata.normalize('NFKD', s).encode('ascii', 'ignore').decode('ascii')
        s = s.lower().strip()
        return re.sub(r'[^a-z0-9]+', '', s)

    def build_base_username(first: str, last: str) -> str:
        f = norm_ascii(first)
        l = norm_ascii(last)
        if not f and not l:
            return 'user'
        if not f:
            return l
        if not l:
            return f
        return f[0] + l  # e.g., jdoe

    def gen_temp_password(length: int = 12) -> str:
        alphabet = string.ascii_letters + string.digits
        # guarantee at least one of each class
        pw = [
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.digits),
        ]
        pw += [secrets.choice(alphabet) for _ in range(max(0, length - len(pw)))]
        secrets.SystemRandom().shuffle(pw)
        return ''.join(pw)

    created = []
    skipped = []

    with shelve.open(DB_FILE, writeback=True) as db:
        # Track already taken usernames across DB + this batch
        taken = set(db.keys())

        for idx, emp in enumerate(employees, start=1):
            # accept multiple key variants
            first = emp.get('first_name') or emp.get('firstname') or emp.get('name')
            last  = emp.get('last_name')  or emp.get('lastname')  or emp.get('surname') or emp.get('family_name')

            if not first or not last:
                skipped.append({'index': idx, 'reason': 'Missing first/last name', 'entry': emp})
                continue

            base = build_base_username(first, last)

            # ensure unique username
            username = base
            i = 1
            while username in taken:
                i += 1
                username = f'{base}{i}'
            taken.add(username)

            # generate strong temporary password
            temp_password = gen_temp_password(12)

            # hash password
            pw_hash = bcrypt.hashpw(temp_password.encode(), bcrypt.gensalt())

            # key pair
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=default_backend()
            )
            public_key = private_key.public_key()

            # encrypt private key with the temp password
            private_bytes = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(temp_password.encode())
            )
            public_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )

            # persist full user record (no plaintext password stored)
            db[username] = {
                'first_name': first,
                'last_name': last,
                'pw_hash': base64.b64encode(pw_hash).decode(),
                'private_key': base64.b64encode(private_bytes).decode(),
                'public_key': base64.b64encode(public_bytes).decode(),
                'PasswordChanged': False,  # CamelCase flag as requested
                'created_at': datetime.now(timezone.utc).isoformat()
            }

            # return per-user output (temp password is ONLY returned here)
            created.append({
                'username': username,
                'first_name': first,
                'last_name': last,
                'temp_password': temp_password,
                'PasswordChanged': False
            })

    status = 201 if created else 400
    return jsonify({
        'created_count': len(created),
        'skipped_count': len(skipped),
        'created': created,
        'skipped': skipped
    }), status

@app.route('/change_password', methods=['POST'])
def change_password():
    """
    JSON body:
    {
      "username": "alice",
      "current_password": "OldPass!",
      "new_password": "NewPass123"
    }
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "JSON body required."}), 400

    username = data.get("username")
    current_password = data.get("current_password")
    new_password = data.get("new_password")

    if not username or not current_password or not new_password:
        return jsonify({"error": "username, current_password, and new_password are required."}), 400

    # minimal password policy
    if len(new_password) < 8:
        return jsonify({"error": "New password must be at least 8 characters."}), 400
    if new_password == current_password:
        return jsonify({"error": "New password must be different from current password."}), 400

    with shelve.open(DB_FILE, writeback=True) as db:
        user = db.get(username)
        if not user:
            return jsonify({"error": "User not found."}), 404

        # Verify current password
        try:
            stored_hash = base64.b64decode(user.get("pw_hash", "").encode())
        except Exception:
            return jsonify({"error": "Corrupted password hash for user."}), 500

        if not bcrypt.checkpw(current_password.encode(), stored_hash):
            return jsonify({"error": "Invalid current password."}), 401

        # Decrypt existing private key with the current password
        try:
            enc_priv_pem = base64.b64decode(user["private_key"].encode())
            private_key = serialization.load_pem_private_key(
                enc_priv_pem,
                password=current_password.encode(),
                backend=default_backend()
            )
        except Exception:
            return jsonify({"error": "Failed to decrypt private key with current password."}), 500

        # Re-encrypt private key with the new password
        try:
            new_private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(new_password.encode())
            )
        except Exception:
            return jsonify({"error": "Failed to re-encrypt private key with new password."}), 500

        # Hash new password
        new_pw_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt())

        # Persist updates
        user["pw_hash"] = base64.b64encode(new_pw_hash).decode()
        user["private_key"] = base64.b64encode(new_private_pem).decode()

        # Ensure the flag exists and is TRUE after any successful change
        user["PasswordChanged"] = True
        # Normalize any legacy key variants to keep DB consistent
        if "password_changed" in user:
            user["password_changed"] = True

        # Optional: audit timestamp
        try:
            from datetime import datetime, timezone
            user["password_changed_at"] = datetime.now(timezone.utc).isoformat()
        except Exception:
            pass

        # (writeback=True ensures in-place mutation is saved)

    return jsonify({
        "message": "Password changed successfully.",
        "username": username,
        "PasswordChanged": True
    }), 200




@app.route('/get_public_key', methods=['GET'])
def get_public_key():
    """
    Query params (GET):
      - username: requester's username
      - password: requester's password
      - target_username: the user whose public key is requested

    Example:
      /get_public_key?username=alice&password=S3cret!&target_username=bob
    """
    username = request.args.get('username')
    password = request.args.get('password')
    target_username = request.args.get('target_username') or request.args.get('target')

    if not username or not password or not target_username:
        return jsonify({
            'error': 'username, password, and target_username are required as query parameters.'
        }), 400

    with shelve.open(DB_FILE) as db:
        # 1) Check requester exists
        requester = db.get(username)
        if not requester:
            return jsonify({'error': 'User not found.'}), 404

        # 2) Enforce first-time password change
        if not requester.get('PasswordChanged', False):
            return jsonify({
                'error': 'You must change your password before using this endpoint.',
                'hint': 'Call /change_password with current_password and new_password.'
            }), 403

        # 3) Verify requester password
        try:
            stored_hash = base64.b64decode(requester.get('pw_hash', '').encode())
        except Exception:
            return jsonify({'error': 'Corrupted password hash for user.'}), 500

        if not bcrypt.checkpw(password.encode(), stored_hash):
            return jsonify({'error': 'Invalid password.'}), 401

        # 4) Fetch target user's public key
        target = db.get(target_username)
        if not target:
            return jsonify({'error': 'Target user not found.'}), 404

        try:
            public_key_b64 = target['public_key']
            public_key_pem = base64.b64decode(public_key_b64).decode()
        except Exception:
            return jsonify({'error': 'Failed to load target user public key.'}), 500

        return jsonify({
            'requester': username,
            'target_username': target_username,
            'public_key': public_key_pem
        }), 200

        
@app.route('/login', methods=['POST'])
def login():
    """
    JSON body:
    {
      "username": "alice",
      "password": "CurrentOrNewPassword"
    }
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({'error': 'JSON body required.'}), 400

    username = data.get('username')
    password = data.get('password')
    if not username or not password:
        return jsonify({'error': 'Username and password are required.'}), 400

    with shelve.open(DB_FILE) as db:
        user = db.get(username)
        if not user:
            return jsonify({'error': 'User not found.'}), 404

        # 1) Enforce password change before first login
        # Default to False if the flag is missing (legacy records)
        if not user.get('PasswordChanged', False):
            return jsonify({
                'error': 'You must change your password before logging in.',
                'hint': 'Call /change_password with current_password and new_password.'
            }), 403

        # 2) Verify password (after password change requirement is satisfied)
        try:
            stored_pw_hash = base64.b64decode(user.get('pw_hash', '').encode())
        except Exception:
            return jsonify({'error': 'Corrupted password hash for user.'}), 500

        if bcrypt.checkpw(password.encode(), stored_pw_hash):
            return jsonify({'message': 'Login successful.', 'username': username}), 200
        else:
            return jsonify({'error': 'Invalid password.'}), 401


from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

@app.route('/sign_doc', methods=['POST'])
def sign_doc():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    document = data.get('document')
    if not username or not password or not document:
        return jsonify({'error': 'Username, password, and document are required.'}), 400

    with shelve.open(DB_FILE) as db:
        user = db.get(username)
        if not user:
            return jsonify({'error': 'User not found.'}), 404

        stored_pw_hash = base64.b64decode(user['pw_hash'])
        if not bcrypt.checkpw(password.encode(), stored_pw_hash):
            return jsonify({'error': 'Invalid password.'}), 401

        # Decrypt private key
        try:
            private_key = serialization.load_pem_private_key(
                base64.b64decode(user['private_key']),
                password=password.encode(),
                backend=default_backend()
            )
        except Exception as e:
            return jsonify({'error': f'Could not decrypt private key: {str(e)}'}), 500

        # Sign the document
        signature = private_key.sign(
            document.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        signature_b64 = base64.b64encode(signature).decode()
        return jsonify({'signature': signature_b64}), 200

@app.route('/delete_keys', methods=['POST'])
def delete_keys():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    if not username or not password:
        return jsonify({'error': 'Username and password are required.'}), 400

    with shelve.open(DB_FILE, writeback=True) as db:
        user = db.get(username)
        if not user:
            return jsonify({'error': 'User not found.'}), 404

        stored_pw_hash = base64.b64decode(user['pw_hash'])
        if not bcrypt.checkpw(password.encode(), stored_pw_hash):
            return jsonify({'error': 'Invalid password.'}), 401

        # Delete user entry
        del db[username]

    return jsonify({'message': 'Key pair and user data deleted.'}), 200
    
@app.route('/get_csr', methods=['GET'])
def get_csr():
    username = request.args.get('username')
    password = request.args.get('password')
    if not username or not password:
        return jsonify({'error': 'Username and password are required.'}), 400

    with shelve.open(DB_FILE) as db:
        user = db.get(username)
        if not user:
            return jsonify({'error': 'User not found.'}), 404
        stored_pw_hash = base64.b64decode(user['pw_hash'])
        if not bcrypt.checkpw(password.encode(), stored_pw_hash):
            return jsonify({'error': 'Invalid password.'}), 401

        private_key = serialization.load_pem_private_key(
            base64.b64decode(user['private_key']),
            password=password.encode(),
            backend=default_backend()
        )

        # Generate CSR
        csr_pem = generate_csr(private_key, username)
        return jsonify({'csr': csr_pem.decode()}), 200

@app.route('/upload_certificate', methods=['POST'])
def upload_certificate():
    data = request.get_json()
    username = data.get('username')
    certificate_pem = data.get('certificate')
    if not username or not certificate_pem:
        return jsonify({'error': 'Username and certificate are required.'}), 400

    with shelve.open(DB_FILE, writeback=True) as db:
        user = db.get(username)
        if not user:
            return jsonify({'error': 'User not found.'}), 404
        user['certificate'] = certificate_pem
    return jsonify({'message': 'Certificate uploaded and stored.'}), 200


@app.route('/get_certificate', methods=['GET'])
def get_certificate():
    username = request.args.get('username')
    if not username:
        return jsonify({'error': 'Username is required.'}), 400

    with shelve.open(DB_FILE) as db:
        user = db.get(username)
        if not user or 'certificate' not in user:
            return jsonify({'error': 'Certificate not found for user.'}), 404
        return jsonify({'certificate': user['certificate']}), 200



if __name__ == '__main__':
    app.run(
        host='0.0.0.0',
        port=5000,
        ssl_context=('server-cert.pem', 'server-key.pem')
    )
    

