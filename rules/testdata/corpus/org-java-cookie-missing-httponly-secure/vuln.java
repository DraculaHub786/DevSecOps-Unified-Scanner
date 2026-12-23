import javax.servlet.http.*;
public class S {
    void set(HttpServletResponse r, String id) {
        r.addCookie(new Cookie("session", id));
    }
}
