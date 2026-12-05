import java.util.Random;

class Tokens {
    String resetToken() {
        return Long.toHexString(new Random().nextLong()); // expect: java/insecure-random
    }

    double session() {
        double sessionKey = Math.random(); // expect: java/insecure-random
        return sessionKey;
    }
}
