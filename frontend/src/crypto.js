import nacl from "tweetnacl";
import * as naclUtil from "tweetnacl-util";

export function bytesToBase64(bytes) {
  return naclUtil.encodeBase64(bytes);
}

export function base64ToBytes(value) {
  return naclUtil.decodeBase64(value);
}

export function generateKeyPair() {
  const pair = nacl.box.keyPair();
  return {
    publicKey: bytesToBase64(pair.publicKey),
    privateKey: bytesToBase64(pair.secretKey)
  };
}

export function encryptMessage(plainText, senderPrivateKeyB64, recipientPublicKeyB64) {
  const nonce = nacl.randomBytes(nacl.box.nonceLength);
  const messageBytes = naclUtil.decodeUTF8(plainText);
  const box = nacl.box(
    messageBytes,
    nonce,
    base64ToBytes(recipientPublicKeyB64),
    base64ToBytes(senderPrivateKeyB64)
  );

  return {
    ciphertext: bytesToBase64(box),
    nonce: bytesToBase64(nonce)
  };
}

export function decryptMessage(ciphertextB64, nonceB64, senderPublicKeyB64, recipientPrivateKeyB64) {
  const opened = nacl.box.open(
    base64ToBytes(ciphertextB64),
    base64ToBytes(nonceB64),
    base64ToBytes(senderPublicKeyB64),
    base64ToBytes(recipientPrivateKeyB64)
  );

  if (!opened) {
    return "[Unable to decrypt]";
  }

  return naclUtil.encodeUTF8(opened);
}
