const crypto = require("crypto");

function legacyEncrypt(key, iv, data) {
  const cipher = crypto.createCipheriv("des-ede3-cbc", key, iv); // expect: js/weak-cipher
  return cipher.update(data);
}

function ecb(key, data) {
  return crypto.createCipheriv("aes-128-ecb", key, null).update(data); // expect: js/weak-cipher
}

function noIv(key, data) {
  return crypto.createCipher("aes-256-cbc", key).update(data); // expect: js/weak-cipher
}
