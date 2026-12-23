class P {
    void run(String arg) throws Exception {
        new ProcessBuilder("convert", arg, "out.png").start();
    }
}
