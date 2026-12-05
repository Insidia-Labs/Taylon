import com.fasterxml.jackson.databind.ObjectMapper;
import java.beans.XMLDecoder;
import java.io.InputStream;
import java.io.ObjectInputStream;

class Loader {
    Object load(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in); // expect: java/unsafe-deserialization
        return ois.readObject();
    }

    Object loadXml(InputStream in) {
        return new XMLDecoder(in).readObject(); // expect: java/unsafe-deserialization
    }

    void typing(ObjectMapper mapper) {
        mapper.enableDefaultTyping(); // expect: java/unsafe-deserialization
    }
}
