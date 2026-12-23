class P {
    void run(String arg) throws Exception {
        Runtime.getRuntime().exec(new String[]{"sh", "-c", "convert " + arg});
    }
}
