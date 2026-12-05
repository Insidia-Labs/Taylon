import java.security.SecureRandom;
import java.util.Random;

class Tokens {
    String resetToken() {
        return Long.toHexString(new SecureRandom().nextLong());
    }

    int jitter() {
        return new Random().nextInt(100);
    }
}
