import javax.servlet.http.Cookie;

class Cookies {
    Cookie session(String id) {
        Cookie c = new Cookie("SESSION", id);
        c.setSecure(false); // expect: java/cookie-insecure
        c.setHttpOnly(false); // expect: java/cookie-insecure
        return c;
    }
}
