import java.security.MessageDigest;
public class H {
    byte[] hash(byte[] b) throws Exception {
        return MessageDigest.getInstance("MD5").digest(b);
    }
}
