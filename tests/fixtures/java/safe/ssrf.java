import java.net.URI;

class Fetcher {
    URI user(String id) {
        return URI.create("https://api.example.com/users/" + id);
    }
}
