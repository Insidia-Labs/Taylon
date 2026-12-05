import java.io.File;
import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import javax.servlet.http.HttpServletRequest;

class Downloads {
    Object read(HttpServletRequest request) throws Exception {
        File f = new File("/srv/files/" + request.getParameter("name")); // expect: java/path-traversal
        byte[] data = Files.readAllBytes(Paths.get("/srv", request.getParameter("file"))); // expect: java/path-traversal
        return new FileInputStream(f);
    }
}
