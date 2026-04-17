# Sechat (Beginner E2EE Messaging MVP)

This is a beginner-friendly, privacy-focused messaging app that follows one core rule:

- Only sender and receiver can read messages.

The server stores and relays encrypted data, but it cannot decrypt messages.

## 1) End-to-End Encryption, Simply

Think of each user having:

- A **public key** (like an open padlock you can share)
- A **private key** (like the only key that opens that lock)

Flow:

1. Alice gets Bob's public key.
2. Alice encrypts message using Bob's public key (and her private key).
3. Server receives ciphertext (scrambled bytes), not plain text.
4. Bob decrypts ciphertext using Alice's public key + Bob's private key.

Without Bob's private key, decryption fails.

## 2) Architecture

- **Frontend (React):**
  - Generates key pair on signup in browser.
  - Stores private key in browser local storage.
  - Encrypts before sending.
  - Decrypts after receiving.

- **Backend (Node + Express + Socket.io + SQLite):**
  - Handles signup/login.
  - Stores users + public keys.
  - Stores encrypted messages only.
  - Relays new encrypted messages via Socket.io.

## 3) Folder Structure

```
Sechat/
  backend/
    package.json
    src/
      auth.js
      db.js
      server.js
  frontend/
    package.json
    index.html
    vite.config.js
    src/
      App.jsx
      crypto.js
      main.jsx
      styles.css
  README.md
```

## 4) Setup Instructions

From project root:

### Backend

```bash
cd backend
npm install
npm run dev
```

Backend runs on `http://localhost:4000`.

### Frontend

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Frontend runs on `http://localhost:5173`.

## 5) Security Basics in This MVP

- We use **tweetnacl** (safe, standard cryptographic library).
- We use `nacl.box` (public key encryption/authentication).
- Server stores only:
  - `ciphertext`
  - `nonce`
  - `senderPublicKey`
- Private keys do not leave the client.

## 6) Limitations (Important)

This is an educational MVP, not production-ready. Current limitations:

- Private key is in browser localStorage (convenient, but weaker against XSS/device compromise).
- No key verification UI (no safety numbers/fingerprints).
- No forward secrecy / ratcheting.
- No multi-device secure key sync.
- No message authentication signatures beyond box authenticity model.

## 7) How Signal Goes Further

Signal adds advanced protections:

- **X3DH**: secure initial key agreement.
- **Double Ratchet**: updates keys frequently.
- **Forward secrecy**: old messages stay safe even if key leaks later.
- **Post-compromise security**: security can recover after compromise.
- **Safety numbers**: users verify identity keys.

## 8) Upgrade Path (Step-by-Step)

1. Replace localStorage key handling with encrypted key storage and secure passphrase unlock.
2. Add key fingerprints and verify-contact flow.
3. Add signed prekeys and one-time prekeys (X3DH-like handshake).
4. Introduce per-message ratcheting (Double Ratchet style).
5. Add secure media encryption and metadata minimization.
6. Add secure backup/multi-device strategy.

## 9) Key Code Walkthrough

- `frontend/src/crypto.js`
  - Generates key pair.
  - Encrypts/decrypts with `tweetnacl`.

- `frontend/src/App.jsx`
  - Signup generates key pair and sends only public key to server.
  - Login requires local private key on that device.
  - Message send encrypts before API call.
  - Message render decrypts locally in browser.

- `backend/src/server.js`
  - Persists encrypted payload only.
  - Emits encrypted message to recipient in real time.
  - Never receives plaintext messages.

## 10) Why the Server Cannot Read Messages

Because the server has only public keys and ciphertext. Decryption needs recipient private key, and that private key is never sent to server.
