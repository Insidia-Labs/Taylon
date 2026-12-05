import java.io.IOException;

class Commands {
    Process ping(String host) throws IOException {
        return new ProcessBuilder("ping", "-c", "1", host).start();
    }

    Process status() throws IOException {
        return Runtime.getRuntime().exec("git status --short");
    }
}
