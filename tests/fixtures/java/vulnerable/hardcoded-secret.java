class Config {
    private static final String DB_PASSWORD = "s3cr3t-Pa55word"; // expect: java/hardcoded-secret
    private String apiKey;

    Config() {
        this.apiKey = "k8Jd93LmQp2Zx7v"; // expect: java/hardcoded-secret
    }
}
