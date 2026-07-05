from flask import Flask, render_template, request, send_from_directory
import opaque
import pysodium
import base64

skS = pysodium.crypto_core_ristretto255_scalar_random()
server_id = "OPAQUE_Test_Server"
secS = None
rec = None


app = Flask(__name__)

@app.route('/', methods=['GET'])
def get_index():
    return render_template('index.html')

@app.route('/create-registration-request', methods=['POST'])
def post_create_registration_request():
    global secS
    data = request.get_json()
    m_b64 = data.get('M') 
    m_bytes = base64.b64decode(m_b64)
    secS, pub = opaque.CreateRegistrationResponse(m_bytes, skS)
    return {'pub': base64.b64encode(pub).decode('utf-8')}

@app.route('/store-user-record', methods=['POST'])
def post_store_user_record():
    global rec, secS
    data = request.get_json()
    rec_b64 = data.get('rec')
    rec_bytes = base64.b64decode(rec_b64)
    rec = opaque.StoreUserRecord(secS, rec_bytes)
    # Note from https://github.com/stef/libopaque/tree/master/python
    # secS contains sensitive data and should be disposed securely after usage in this step.
    # Since memory management in Python is handled by the GC, we can't guarantee that secS will be cleared.
    # However, for the sake of demonstration, I'll set it to None.
    secS = None
    return {'result': 'Success'}

@app.route('/create-credential-response', methods=['POST'])
def post_create_credential_response():
    global rec, secS, server_id
    data = request.get_json()
    pub_b64 = data.get('pub')
    pub_bytes = base64.b64decode(pub_b64)
    client_id = data.get('client_id')
    ids = opaque.Ids(client_id, server_id) 

    if rec is None:
        return {'error': 'User record not found. Please register first.'}, 400

    resp, sk, secS = opaque.CreateCredentialResponse(pub_bytes, rec, ids, server_id.encode('utf-8'))
    print(f"Calculated shared secret: {base64.b64encode(sk).decode('utf-8')}")
    return {'resp': base64.b64encode(resp).decode('utf-8')}

@app.route('/authenticate-user', methods=['POST'])
def post_authenticate_user():
    global secS
    data = request.get_json()
    auth_b64 = data.get('auth')
    auth_bytes = base64.b64decode(auth_b64)
    try:
        opaque.UserAuth(secS, auth_bytes)
        return {'result': 'Authentication successful.'}
    except ValueError as e:
        return {'error': 'Authentication failed.'}, 401
    finally:
        secS = None

@app.route('/static/<filename>', methods=['GET'])
def download_file(filename):
    return send_from_directory('static', filename)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
