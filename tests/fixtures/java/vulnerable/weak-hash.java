import java.security.MessageDigest;
import org.apache.commons.codec.digest.DigestUtils;

class Hashes {
    byte[] md5(byte[] data) throws Exception {
        return MessageDigest.getInstance("MD5").digest(data); // expect: java/weak-hash
    }

    byte[] sha1(byte[] data) throws Exception {
        return java.security.MessageDigest.getInstance("SHA-1").digest(data); // expect: java/weak-hash
    }

    String hex(String s) {
        return DigestUtils.md5Hex(s); // expect: java/weak-hash
    }
}
