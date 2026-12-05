import java.io.InputStream;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;

class Parser {
    Object parse(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance(); // expect: java/xxe
        return dbf.newDocumentBuilder().parse(in);
    }

    Object stream(InputStream in) throws Exception {
        return XMLInputFactory.newInstance().createXMLStreamReader(in); // expect: java/xxe
    }
}
