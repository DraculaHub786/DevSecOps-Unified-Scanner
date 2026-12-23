public class Ops {
    void ping(String host) throws Exception {
        new ProcessBuilder("ping", "-c", "1", host).start();
    }
}
