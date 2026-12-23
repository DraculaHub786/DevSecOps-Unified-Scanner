import javax.xml.parsers.*;
public class Xml {
    Object parse(java.io.InputStream in) throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);
    }
}
