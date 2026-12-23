import javax.servlet.http.*;
public class S {
    void set(HttpServletResponse r, String id) {
        Cookie c = new Cookie("session", id);
        c.setHttpOnly(true);
        c.setSecure(true);
        r.addCookie(c);
    }
}
