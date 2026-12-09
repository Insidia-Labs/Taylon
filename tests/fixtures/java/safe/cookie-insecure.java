import javax.servlet.http.Cookie;

class Cookies {
    Cookie session(String id) {
        Cookie c = new Cookie("SESSION", id);
        c.setSecure(true);
        c.setHttpOnly(true);
        return c;
    }
}
