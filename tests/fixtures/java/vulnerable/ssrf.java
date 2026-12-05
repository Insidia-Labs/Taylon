import java.net.URL;
import org.springframework.web.client.RestTemplate;

class Fetcher {
    Object fetch(String host) throws Exception {
        return new URL("https://" + host + "/status").openStream(); // expect: java/ssrf
    }

    Object rest(RestTemplate rest, String host) {
        return rest.getForObject("http://" + host + "/api", String.class); // expect: java/ssrf
    }
}
