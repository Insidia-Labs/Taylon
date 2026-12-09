import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;

class Loader {
    Settings load(InputStream in) throws Exception {
        return new ObjectMapper().readValue(in, Settings.class);
    }
}
