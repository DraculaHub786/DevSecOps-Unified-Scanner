import java.security.MessageDigest;
public class H {
    byte[] hash(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }
}
