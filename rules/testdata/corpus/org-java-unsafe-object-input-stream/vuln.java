import java.io.*;
public class Loader {
    Object load(InputStream in) throws Exception {
        return new ObjectInputStream(in).readObject();
    }
}
