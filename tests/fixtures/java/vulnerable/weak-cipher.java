import javax.crypto.Cipher;

class Ciphers {
    Cipher des() throws Exception {
        return Cipher.getInstance("DES/CBC/PKCS5Padding"); // expect: java/weak-cipher
    }

    Cipher ecb() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding"); // expect: java/weak-cipher
    }

    Cipher defaultMode() throws Exception {
        return Cipher.getInstance("AES"); // expect: java/weak-cipher
    }
}
