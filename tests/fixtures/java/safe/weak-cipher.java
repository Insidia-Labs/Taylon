import javax.crypto.Cipher;

class Ciphers {
    Cipher gcm() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}
