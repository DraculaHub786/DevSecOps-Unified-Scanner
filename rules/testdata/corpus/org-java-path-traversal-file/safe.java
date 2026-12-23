import java.io.File;
public class Files {
    File open(String name) {
        return new File("/srv/uploads", new File(name).getName());
    }
}
