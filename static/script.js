(async () => {
    const SERVER_ID = 'OPAQUE_Test_Server';

    await libopaque.ready;

    document.getElementById('register-button').addEventListener('click', async () => {
        const username = document.getElementById('register-username').value;
        const password = document.getElementById('register-password').value;

        const { sec, M } = libopaque.createRegistrationRequest({pwdU: password});
        const M_b64 = M.toBase64();

        const response = await fetch('/create-registration-request', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                'M': M_b64
            })
        });

        const { pub } = await response.json();
        const pub_binary = Uint8Array.fromBase64(pub);

        const { rec, export_key } = libopaque.finalizeRequest({
            sec: sec,
            pub: pub_binary,
            ids: {
                idU: username,
                idS: SERVER_ID
            }
        });

        console.log('Export Key:', export_key.toBase64());
        const rec_b64 = rec.toBase64();

        const finalizeResponse = await fetch('/store-user-record', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                'rec': rec_b64
            })
        });

        const { result } = await finalizeResponse.json();

        alert(`Registration completed. Server response: ${result}`);
    });

    document.getElementById('authenticate-button').addEventListener('click', async () => {
        const username = document.getElementById('authenticate-username').value;
        const password = document.getElementById('authenticate-password').value;

        const { pub, sec } = libopaque.createCredentialRequest({pwdU: password});

        const pub_b64 = pub.toBase64();

        const response = await fetch('/create-credential-response', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                'client_id': username,
                'pub': pub_b64
            })
        });

        if (response.status !== 200) {
            const errorData = await response.json();
            alert(`Error: ${errorData.error}`);
            return;
        }

        const { resp } = await response.json();
        const resp_binary = Uint8Array.fromBase64(resp);

        let sk, authU, export_key;

        try {
            ({ sk, authU, export_key } = libopaque.recoverCredentials({
                resp: resp_binary,
                sec: sec,
                context: SERVER_ID,
                ids: {
                    idU: username,
                    idS: SERVER_ID
                }
            }));
        } catch (error) {
            alert(`Error during credential recovery: ${error.message}`);
            return;
        }

        console.log('Shared Secret:', sk.toBase64());
        console.log('Export Key:', export_key.toBase64());
        
        const auth_b64 = authU.toBase64();

        const authResponse = await fetch('/authenticate-user', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                'client_id': username,
                'auth': auth_b64
            })
        });

        if (authResponse.status !== 200) {
            const errorData = await authResponse.json();
            alert(`Error: ${errorData.error}`);
            return;
        }

        const authResult = await authResponse.json();
        alert(`Authentication completed. Server response: ${authResult.result}`);
    });
})();