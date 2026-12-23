import java.security.MessageDigest;
class H { byte[] h(byte[] b) throws Exception { return MessageDigest.getInstance("SHA-512").digest(b); } }
