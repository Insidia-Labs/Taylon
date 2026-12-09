import java.io.IOException;

class Commands {
    Process ping(String host) throws IOException {
        return Runtime.getRuntime().exec("ping -c 1 " + host); // expect: java/command-injection
    }

    Process run(String cmd) throws IOException {
        Runtime rt = Runtime.getRuntime();
        return rt.exec(cmd); // expect: java/command-injection
    }

    Process shell(String script) throws IOException {
        return new ProcessBuilder("sh", "-c", script).start(); // expect: java/command-injection
    }
}
