import java.io.*;
public class Loader {
    String load(InputStream in) throws Exception {
        return new String(in.readAllBytes());
    }
}
