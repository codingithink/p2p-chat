const peer = new RTCPeerConnection({
  iceServers: [{ urls: 'stun:https://google.com' }] // Free Google STUN server
});

let dataChannel;
let sharedSecretKey;
let localKeyPair;

// 1. Generate ECDH Key Pair for End-to-End Encryption
async function generateKeys() {
  localKeyPair = await window.crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveKey"]
  );
}

// 2. Derive Shared AES-GCM Key from Friend's Public Key
async function deriveSecret(remotePublicKeyJwk) {
  const remoteKey = await window.crypto.subtle.importKey(
    "jwk",
    remotePublicKeyJwk,
    { name: "ECDH", namedCurve: "P-256" },
    true,
    []
  );
  sharedSecretKey = await window.crypto.subtle.deriveKey(
    { name: "ECDH", public: remoteKey },
    localKeyPair.privateKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

// 3. Encrypt & Decrypt Helpers
async function encryptMessage(text) {
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(text);
  const ciphertext = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv },
    sharedSecretKey,
    encoded
  );
  return JSON.stringify({
    iv: Array.from(iv),
    data: Array.from(new Uint8Array(ciphertext))
  });
}

async function decryptMessage(payloadJson) {
  const payload = JSON.parse(payloadJson);
  const iv = new Uint8Array(payload.iv);
  const data = new Uint8Array(payload.data);
  const decrypted = await window.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv },
    sharedSecretKey,
    data
  );
  return new TextDecoder().decode(decrypted);
}

// 4. Setup DataChannel Events
function setupChannel(channel) {
  channel.onopen = () => {
    document.getElementById('setup').classList.add('hidden');
    document.getElementById('chatArea').classList.remove('hidden');
    logMessage("System: Encrypted P2P connection established!");
  };
  channel.onmessage = async (e) => {
    const plainText = await decryptMessage(e.data);
    logMessage("Friend: " + plainText);
  };
}

function logMessage(msg) {
  const box = document.getElementById('chatBox');
  box.innerHTML += `<div>${msg}</div>`;
  box.scrollTop = box.scrollHeight;
}

// 5. Host Flow (User A)
document.getElementById('createBtn').onclick = async () => {
  await generateKeys();
  dataChannel = peer.createDataChannel("chat");
  setupChannel(dataChannel);

  const offer = await peer.createOffer();
  await peer.setLocalDescription(offer);

  peer.onicecandidate = async (e) => {
    if (!e.candidate) { // Wait until all network paths are gathered
      const pubKeyJwk = await window.crypto.subtle.exportKey("jwk", localKeyPair.publicKey);
      const bundle = JSON.stringify({ sdp: peer.localDescription, key: pubKeyJwk });
      document.getElementById('localCode').value = btoa(bundle);
    }
  };
};

// 6. Connect Flow (Both Users)
document.getElementById('connectBtn').onclick = async () => {
  const remoteBundle = JSON.parse(atob(document.getElementById('remoteCode').value));
  
  if (!localKeyPair) {
    // User B (Guest) receiving an offer
    await generateKeys();
    peer.ondatachannel = (e) => {
      dataChannel = e.channel;
      setupChannel(dataChannel);
    };
    await peer.setRemoteDescription(remoteBundle.sdp);
    await deriveSecret(remoteBundle.key);

    const answer = await peer.createAnswer();
    await peer.setLocalDescription(answer);

    peer.onicecandidate = async (e) => {
      if (!e.candidate) {
        const pubKeyJwk = await window.crypto.subtle.exportKey("jwk", localKeyPair.publicKey);
        const bundle = JSON.stringify({ sdp: peer.localDescription, key: pubKeyJwk });
        document.getElementById('localCode').value = btoa(bundle);
      }
    };
  } else {
    // User A (Host) receiving the answer
    await peer.setRemoteDescription(remoteBundle.sdp);
    await deriveSecret(remoteBundle.key);
  }
};

// 7. Send Message
document.getElementById('sendBtn').onclick = async () => {
  const input = document.getElementById('msgInput');
  if (!input.value) return;
  const encrypted = await encryptMessage(input.value);
  dataChannel.send(encrypted);
  logMessage("You: " + input.value);
  input.value = "";
};
